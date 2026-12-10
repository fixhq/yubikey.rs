//! MS Container Map Records.

// Adapted from yubico-piv-tool:
// <https://github.com/Yubico/yubico-piv-tool/>
//
// Copyright (c) 2014-2016 Yubico AB
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//   * Redistributions of source code must retain the above copyright
//     notice, this list of conditions and the following disclaimer.
//
//   * Redistributions in binary form must reproduce the above
//     copyright notice, this list of conditions and the following
//     disclaimer in the documentation and/or other materials provided
//     with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
// A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use crate::{Error, Result, YubiKey, consts::CB_OBJ_MAX, piv::SlotId, serialization::*};
use log::error;

const OBJ_MSCMAP: u32 = 0x005f_ff10;

const TAG_MSCMAP: u8 = 0x81;

/// MS Container Map records.
///
/// Defined in Microsoft's Smart Card Minidriver Specification:
/// <https://docs.microsoft.com/en-us/previous-versions/windows/hardware/design/dn631754(v=vs.85)>
#[derive(Clone, Debug)]
pub struct MsContainer {
    /// Container name.
    pub name: [u16; Self::NAME_LEN],

    /// Card slot.
    pub slot: SlotId,

    /// Key spec.
    pub key_spec: u8,

    /// Key size in bits.
    pub key_size_bits: u16,

    /// Flags.
    pub flags: u8,

    /// PIN ID.
    pub pin_id: u8,

    /// Associated ECHD container.
    pub associated_echd_container: u8,

    /// Cert fingerprint.
    pub cert_fingerprint: [u8; Self::CERT_FINGERPRINT_LEN],
}

impl MsContainer {
    /// Container name length in UTF-16 chars.
    const NAME_LEN: usize = 40;

    /// Container name length in bytes.
    const NAME_BYTES: usize = 2 * Self::NAME_LEN;

    /// Container record length: 27 = 80 + 1 + 1 + 2 + 1 + 1 + 1 + 20
    const REC_LEN: usize = (2 * Self::NAME_LEN) + 27;

    /// Length of a certificate fingerprint.
    const CERT_FINGERPRINT_LEN: usize = 20;

    /// Read MS Container Map records.
    ///
    /// Returns an empty list if no container map is stored. A container map
    /// that is stored but cannot be understood is [`Error::InvalidObject`],
    /// not an empty list.
    pub fn read_mscmap(yubikey: &mut YubiKey) -> Result<Vec<Self>> {
        let txn = yubikey.begin_transaction()?;

        let response = match txn.fetch_object(OBJ_MSCMAP) {
            Ok(response) => response,
            Err(Error::NotFound) => return Ok(vec![]),
            Err(e) => return Err(e),
        };

        Self::parse_mscmap(&response)
    }

    /// Parse the contents of the container map object.
    fn parse_mscmap(object: &[u8]) -> Result<Vec<Self>> {
        // An object that was cleared comes back empty.
        if object.is_empty() {
            return Ok(vec![]);
        }

        let (rest, tlv) = Tlv::parse(object).map_err(|_| Error::InvalidObject)?;

        if !rest.is_empty() || tlv.tag != TAG_MSCMAP {
            return Err(Error::InvalidObject);
        }

        // Whole records only: a partial record at the end means the map is
        // damaged.
        let (records, partial) = tlv.value.as_chunks::<{ Self::REC_LEN }>();

        if !partial.is_empty() {
            return Err(Error::InvalidObject);
        }

        records
            .iter()
            .map(|record| MsContainer::new(record))
            .collect()
    }

    /// Write MS Container Map records.
    pub fn write_mscmap(yubikey: &mut YubiKey, containers: &[Self]) -> Result<()> {
        let txn = yubikey.begin_transaction()?;

        if containers.is_empty() {
            return txn.save_object(OBJ_MSCMAP, &[]);
        }

        let data_len = containers
            .len()
            .checked_mul(Self::REC_LEN)
            .ok_or(Error::SizeError)?;

        let mut buf = [0u8; CB_OBJ_MAX];
        let mut object = TlvWriter::new(&mut buf);

        object.write_as(TAG_MSCMAP, data_len, |records| {
            let (records, _) = records.as_chunks_mut::<{ Self::REC_LEN }>();
            for (record, container) in records.iter_mut().zip(containers) {
                *record = container.to_bytes();
            }
            Ok(())
        })?;

        txn.save_object(OBJ_MSCMAP, object.written())
    }

    /// Parse a container record from a byte slice.
    pub fn new(bytes: &[u8]) -> Result<Self> {
        // A record is the name followed by the fixed fields, and nothing else.
        let layout = <&[u8; Self::REC_LEN]>::try_from(bytes)
            .ok()
            .and_then(|record| record.split_first_chunk::<{ Self::NAME_BYTES }>());

        let Some((
            name_bytes,
            &[
                slot,
                key_spec,
                key_size_low,
                key_size_high,
                flags,
                pin_id,
                associated_echd_container,
                ref cert_fingerprint @ ..,
            ],
        )) = layout
        else {
            error!(
                "couldn't parse PIV container: expected {}-bytes, got {}-bytes",
                Self::REC_LEN,
                bytes.len()
            );
            return Err(Error::ParseError);
        };

        let mut name = [0u16; Self::NAME_LEN];
        for (unit, chunk) in name.iter_mut().zip(name_bytes.as_chunks::<2>().0) {
            *unit = u16::from_le_bytes(*chunk);
        }

        Ok(Self {
            name,
            slot: slot.try_into()?,
            key_spec,
            key_size_bits: u16::from_le_bytes([key_size_low, key_size_high]),
            flags,
            pin_id,
            associated_echd_container,
            cert_fingerprint: cert_fingerprint.try_into().map_err(|_| Error::ParseError)?,
        })
    }

    /// Parse the container name as a UTF-16 string.
    pub fn parse_name(&self) -> Result<String> {
        String::from_utf16(&self.name).map_err(|_| Error::ParseError)
    }

    /// Serialize a container record.
    pub fn to_bytes(&self) -> [u8; Self::REC_LEN] {
        let [key_size_low, key_size_high] = self.key_size_bits.to_le_bytes();

        // The fields in the order they are stored, after the name.
        let fields = [
            self.slot.into(),
            self.key_spec,
            key_size_low,
            key_size_high,
            self.flags,
            self.pin_id,
            self.associated_echd_container,
        ];

        let content = self
            .name
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .chain(fields)
            .chain(self.cert_fingerprint);

        // Filled by pairing bytes up rather than by index. The pieces add up
        // to exactly `REC_LEN`, which the round-trip test checks.
        let mut bytes = [0u8; Self::REC_LEN];
        for (to, from) in bytes.iter_mut().zip(content) {
            *to = from;
        }

        bytes
    }
}

impl<'a> TryFrom<&'a [u8]> for MsContainer {
    type Error = Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self> {
        Self::new(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::MsContainer;
    use crate::{Error, piv::SlotId};

    /// Builds a record with a distinct value in every byte position.
    fn record() -> [u8; MsContainer::REC_LEN] {
        let mut bytes = [0u8; MsContainer::REC_LEN];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = i as u8;
        }
        // The slot byte must be a valid slot ID.
        bytes[2 * MsContainer::NAME_LEN] = SlotId::Signature.into();
        bytes
    }

    #[test]
    fn record_round_trip() {
        let bytes = record();
        let container = MsContainer::new(&bytes).expect("valid record");

        assert_eq!(container.name[0], u16::from_le_bytes([0, 1]));
        assert_eq!(container.name[39], u16::from_le_bytes([78, 79]));
        assert_eq!(container.slot, SlotId::Signature);
        assert_eq!(container.key_spec, 81);
        assert_eq!(container.key_size_bits, u16::from_le_bytes([82, 83]));
        assert_eq!(container.cert_fingerprint[0], 87);
        assert_eq!(container.to_bytes(), bytes);
    }

    /// The container map object: one `81` TLV holding whole records.
    fn map_object(records: usize, extra: &[u8]) -> Vec<u8> {
        let mut value = Vec::new();
        for _ in 0..records {
            value.extend_from_slice(&record());
        }
        value.extend_from_slice(extra);

        let mut object = vec![0x81, 0x82, (value.len() >> 8) as u8, value.len() as u8];
        object.extend_from_slice(&value);
        object
    }

    #[test]
    fn container_map_is_parsed() {
        assert_eq!(MsContainer::parse_mscmap(&[]).map(|map| map.len()), Ok(0));

        let map = MsContainer::parse_mscmap(&map_object(2, &[])).expect("two records");
        assert_eq!(map.len(), 2);
        assert_eq!(map[1].to_bytes(), record());
    }

    /// A damaged map is an error, not an empty or shortened list.
    #[test]
    fn damaged_container_map_is_refused() {
        let invalid =
            |object: &[u8]| MsContainer::parse_mscmap(object).err() == Some(Error::InvalidObject);

        // A partial record after the whole ones.
        assert!(invalid(&map_object(1, &[0x00; 10])));

        // Wrong tag.
        let mut wrong_tag = map_object(1, &[]);
        wrong_tag[0] = 0x82;
        assert!(invalid(&wrong_tag));

        // Bytes after the map, and a length that runs past the data.
        let mut trailing = map_object(1, &[]);
        trailing.push(0x00);
        assert!(invalid(&trailing));
        assert!(invalid(&map_object(1, &[])[..50]));
    }

    #[test]
    fn record_wrong_length() {
        let bytes = record();
        assert_eq!(
            MsContainer::new(&bytes[..bytes.len() - 1]).err(),
            Some(Error::ParseError)
        );
    }
}
