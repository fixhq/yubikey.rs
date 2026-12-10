//! Serialization functions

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

// This module takes apart and builds the byte strings exchanged with the
// device. It must never panic on what a device sends, so indexing and
// unchecked arithmetic are not allowed in it: every access is a checked one.
// (The unit tests below are exempt.)
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use crate::{Buffer, Error, ObjectId, Result};

pub const OBJ_DISCOVERY: u32 = 0x7e;

/// A Type-Length-Value object that has been parsed from a buffer.
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) value: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// Parses a `Tlv` from a buffer, returning the remainder of the buffer.
    pub(crate) fn parse(buffer: &'a [u8]) -> Result<(&'a [u8], Self)> {
        let (&tag, after_tag) = buffer.split_first().ok_or(Error::SizeError)?;
        let (len, len_size) = decode_length(after_tag).ok_or(Error::SizeError)?;

        let (value, rest) = after_tag
            .get(len_size..)
            .and_then(|after_len| after_len.split_at_checked(len))
            .ok_or(Error::SizeError)?;

        Ok((rest, Tlv { tag, value }))
    }

    /// Takes a [`Buffer`] containing a single `Tlv` with the given tag, and returns a
    /// `Buffer` containing only the value part of the `Tlv`.
    pub(crate) fn parse_single(mut buffer: Buffer, tag: u8) -> Result<Buffer> {
        let (&actual_tag, after_tag) = buffer.split_first().ok_or(Error::SizeError)?;
        let (len, len_size) = decode_length(after_tag).ok_or(Error::SizeError)?;

        if actual_tag != tag {
            return Err(Error::GenericError);
        };

        // `len` is device-declared; make sure the value it describes lies
        // inside the buffer before moving it to the front.
        let start = len_size.checked_add(1).ok_or(Error::SizeError)?;
        let end = start.checked_add(len).ok_or(Error::SizeError)?;

        if end > buffer.len() {
            return Err(Error::SizeError);
        }

        buffer.copy_within(start..end, 0);
        buffer.truncate(len);
        Ok(buffer)
    }

    /// Writes a TLV to the given buffer.
    pub(crate) fn write(buffer: &mut [u8], tag: u8, value: &[u8]) -> Result<usize> {
        let (slot, written) = value_slot(buffer, tag, value.len())?;
        slot.copy_from_slice(value);
        Ok(written)
    }

    /// Writes a TLV to the given buffer.
    ///
    /// `value` is guaranteed to be called with a mutable slice of length `length`.
    pub(crate) fn write_as<Gen>(
        buffer: &mut [u8],
        tag: u8,
        length: usize,
        value: Gen,
    ) -> Result<usize>
    where
        Gen: FnOnce(&mut [u8]) -> Result<()>,
    {
        let (slot, written) = value_slot(buffer, tag, length)?;
        value(slot)?;
        Ok(written)
    }
}

/// Writes one TLV after another into a fixed buffer, keeping track of how much
/// has been written.
///
/// This replaces the pattern of carrying an offset by hand and slicing the
/// buffer at it for each field.
pub(crate) struct TlvWriter<'a> {
    buffer: &'a mut [u8],
    len: usize,
}

impl<'a> TlvWriter<'a> {
    /// Start writing at the beginning of `buffer`.
    pub(crate) fn new(buffer: &'a mut [u8]) -> Self {
        Self { buffer, len: 0 }
    }

    /// Append a TLV. [`Error::SizeError`] if the buffer has no room for it.
    pub(crate) fn write(&mut self, tag: u8, value: &[u8]) -> Result<()> {
        let unused = self.buffer.get_mut(self.len..).ok_or(Error::SizeError)?;
        let written = Tlv::write(unused, tag, value)?;
        self.advance(written)
    }

    /// Append a TLV whose `length`-byte value is filled in by `value`.
    #[cfg(any(test, feature = "untested"))]
    pub(crate) fn write_as<Gen>(&mut self, tag: u8, length: usize, value: Gen) -> Result<()>
    where
        Gen: FnOnce(&mut [u8]) -> Result<()>,
    {
        let unused = self.buffer.get_mut(self.len..).ok_or(Error::SizeError)?;
        let written = Tlv::write_as(unused, tag, length, value)?;
        self.advance(written)
    }

    fn advance(&mut self, written: usize) -> Result<()> {
        self.len = self.len.checked_add(written).ok_or(Error::SizeError)?;
        Ok(())
    }

    /// Number of bytes written so far.
    #[cfg(any(test, feature = "untested"))]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Everything written so far.
    pub(crate) fn written(&self) -> &[u8] {
        self.buffer.get(..self.len).unwrap_or_default()
    }
}

/// Writes the tag and length of a TLV to the start of `buffer` and returns
/// the `length` bytes that follow them, for the value to be written into,
/// together with the size of the whole TLV.
///
/// A buffer too small for the whole TLV is [`Error::SizeError`].
fn value_slot(buffer: &mut [u8], tag: u8, length: usize) -> Result<(&mut [u8], usize)> {
    let (tag_byte, after_tag) = buffer.split_first_mut().ok_or(Error::SizeError)?;
    let len_size = set_length(after_tag, length)?;

    let slot = after_tag
        .get_mut(len_size..)
        .and_then(|after_len| after_len.get_mut(..length))
        .ok_or(Error::SizeError)?;

    *tag_byte = tag;

    let written = len_size
        .checked_add(1)
        .and_then(|header| header.checked_add(length))
        .ok_or(Error::SizeError)?;

    Ok((slot, written))
}

/// Writes `length` as a TLV length field to the start of `buffer` and returns
/// the number of bytes the field takes.
///
/// A length that the two-byte long form (`82 xx xx`) cannot express is
/// refused with [`Error::SizeError`] rather than written with its upper bits
/// dropped. So is a buffer too small for the field.
pub(crate) fn set_length(buffer: &mut [u8], length: usize) -> Result<usize> {
    let [high, low] = u16::try_from(length)
        .map_err(|_| Error::SizeError)?
        .to_be_bytes();

    let (short, medium, long);
    let field: &[u8] = if high == 0 && low < 0x80 {
        short = [low];
        &short
    } else if high == 0 {
        medium = [0x81, low];
        &medium
    } else {
        long = [0x82, high, low];
        &long
    };

    buffer
        .get_mut(..field.len())
        .ok_or(Error::SizeError)?
        .copy_from_slice(field);

    Ok(field.len())
}

/// Number of bytes [`set_length`] uses to encode `length`.
///
/// Callers that pre-compute a TLV's size must use this rather than their own
/// thresholds, so the two can never disagree.
pub(crate) fn get_length_size(length: usize) -> usize {
    if length < 0x80 {
        1
    } else if length < 0x100 {
        2
    } else {
        3
    }
}

/// Size of a whole TLV (tag, length field and value) whose value is
/// `value_len` bytes, or `None` if that does not fit in a `usize`.
pub(crate) fn tlv_size(value_len: usize) -> Option<usize> {
    get_length_size(value_len)
        .checked_add(1)?
        .checked_add(value_len)
}

/// Reads a TLV length field from the start of `buffer`.
///
/// Returns the length it encodes and the number of bytes the field takes, or
/// `None` if the buffer does not start with a complete length field in one of
/// the three forms the device uses.
///
/// The first form reads `0x80` as a length of 128. That is not valid ASN.1,
/// where `0x80` marks an indefinite length, but the device relies on it: see
/// the comment on RSA keys in `piv::read_public_key`.
pub(crate) fn decode_length(buffer: &[u8]) -> Option<(usize, usize)> {
    match *buffer {
        [length @ 0x00..=0x80, ..] => Some((usize::from(length), 1)),
        [0x81, length, ..] => Some((usize::from(length), 2)),
        [0x82, high, low, ..] => Some((usize::from(u16::from_be_bytes([high, low])), 3)),
        _ => None,
    }
}

/// Writes the object ID header (`5c <len> <id>`) for a `GET DATA` or
/// `PUT DATA` command to the start of `buffer` and returns its length.
///
/// Only the two forms PIV uses are accepted: the one-byte discovery object
/// and three-byte object IDs. Any other ID is refused with
/// [`Error::InvalidObject`]; writing a header without an ID for it would send
/// the device a request that names no object. A buffer too small for the
/// header is [`Error::SizeError`].
pub(crate) fn set_object(object_id: ObjectId, buffer: &mut [u8]) -> Result<usize> {
    let [_, id_high, id_mid, id_low] = object_id.to_be_bytes();

    let (discovery, piv_object);
    let header: &[u8] = if object_id == OBJ_DISCOVERY {
        discovery = [0x5c, 1, id_low];
        &discovery
    } else if (0x01_0000..=0xff_ffff).contains(&object_id) {
        piv_object = [0x5c, 3, id_high, id_mid, id_low];
        &piv_object
    } else {
        return Err(Error::InvalidObject);
    };

    buffer
        .get_mut(..header.len())
        .ok_or(Error::SizeError)?
        .copy_from_slice(header);

    Ok(header.len())
}

#[cfg(test)]
mod tests {
    use super::{OBJ_DISCOVERY, Tlv, decode_length, get_length_size, set_length, set_object};
    use crate::{Buffer, Error};

    #[test]
    fn object_header_for_a_three_byte_id() {
        let mut buffer = [0u8; 8];
        assert_eq!(set_object(0x005f_c102, &mut buffer), Ok(5));
        assert_eq!(&buffer[..5], &[0x5c, 0x03, 0x5f, 0xc1, 0x02]);
    }

    #[test]
    fn object_header_for_the_discovery_object() {
        let mut buffer = [0u8; 8];
        assert_eq!(set_object(OBJ_DISCOVERY, &mut buffer), Ok(3));
        assert_eq!(&buffer[..3], &[0x5c, 0x01, 0x7e]);
    }

    /// IDs that are neither form used to produce a header with no ID in it.
    #[test]
    fn other_object_ids_are_refused() {
        for object_id in [0, 0x7d, 0x7f, 0xff, 0xffff, 0x0100_0000, u32::MAX] {
            let mut buffer = [0u8; 8];
            assert_eq!(
                set_object(object_id, &mut buffer),
                Err(Error::InvalidObject),
                "{object_id:#x}"
            );
            assert_eq!(buffer, [0u8; 8], "nothing is written for {object_id:#x}");
        }
    }

    #[test]
    fn object_header_needs_room() {
        assert_eq!(
            set_object(0x005f_c102, &mut [0u8; 4]),
            Err(Error::SizeError)
        );
        assert_eq!(set_object(0x005f_c102, &mut []), Err(Error::SizeError));
    }

    #[test]
    fn lengths_round_trip_at_every_form_boundary() {
        for length in [0, 1, 0x7f, 0x80, 0xff, 0x100, 0x0bf7, 0xffff] {
            let mut buffer = [0u8; 3];
            let written = set_length(&mut buffer, length).expect("length fits");
            assert_eq!(written, get_length_size(length), "{length}");

            assert_eq!(decode_length(&buffer[..written]), Some((length, written)));
        }
    }

    /// The three forms the device uses, including its reading of `80` as 128,
    /// and nothing else.
    #[test]
    fn length_fields_are_decoded() {
        assert_eq!(decode_length(&[0x00]), Some((0, 1)));
        assert_eq!(decode_length(&[0x7f, 0xaa]), Some((127, 1)));
        assert_eq!(decode_length(&[0x80]), Some((128, 1)));
        assert_eq!(decode_length(&[0x81, 0xff]), Some((255, 2)));
        assert_eq!(decode_length(&[0x82, 0x01, 0x00, 0xaa]), Some((256, 3)));
        assert_eq!(decode_length(&[0x82, 0xff, 0xff]), Some((0xffff, 3)));

        // Incomplete fields and forms that are not used.
        for field in [
            &[][..],
            &[0x81],
            &[0x82],
            &[0x82, 0x01],
            &[0x83, 0, 0, 1],
            &[0xff],
        ] {
            assert_eq!(decode_length(field), None, "{field:02x?}");
        }
    }

    #[test]
    fn length_that_does_not_fit_is_refused() {
        // More than the long form can express.
        assert_eq!(set_length(&mut [0u8; 3], 0x1_0000), Err(Error::SizeError));
        // Buffer too small for the form the length needs.
        assert_eq!(set_length(&mut [], 1), Err(Error::SizeError));
        assert_eq!(set_length(&mut [0u8; 1], 0x80), Err(Error::SizeError));
        assert_eq!(set_length(&mut [0u8; 2], 0x100), Err(Error::SizeError));
    }

    #[test]
    fn writer_appends_fields_and_refuses_overflow() {
        use super::TlvWriter;

        let mut buffer = [0u8; 8];
        let mut writer = TlvWriter::new(&mut buffer);
        assert_eq!(writer.len(), 0);
        assert!(writer.written().is_empty());

        writer.write(0x80, &[0x11]).expect("fits");
        writer
            .write_as(0xaa, 2, |value| {
                value.copy_from_slice(&[1, 2]);
                Ok(())
            })
            .expect("fits");
        assert_eq!(writer.written(), [0x80, 0x01, 0x11, 0xaa, 0x02, 0x01, 0x02]);
        assert_eq!(writer.len(), 7);

        // One byte is left; a field needs at least two. Nothing changes.
        assert_eq!(writer.write(0xab, &[]), Err(Error::SizeError));
        assert_eq!(writer.len(), 7);
    }

    #[test]
    fn tlv_write_then_parse() {
        let mut buffer = [0u8; 300];
        let value = [0x5a; 200];
        let written = Tlv::write(&mut buffer, 0x53, &value).expect("fits");
        assert_eq!(written, 1 + 2 + 200);

        let (rest, tlv) = Tlv::parse(&buffer[..written + 2]).expect("well-formed");
        assert_eq!(tlv.tag, 0x53);
        assert_eq!(tlv.value, &value);
        assert_eq!(rest.len(), 2);
    }

    #[test]
    fn tlv_with_a_length_longer_than_the_data_is_refused() {
        // Declares 5 bytes, provides 2.
        assert_eq!(
            Tlv::parse(&[0x53, 0x05, 0xaa, 0xbb]).err(),
            Some(Error::SizeError)
        );
        assert_eq!(
            Tlv::parse_single(Buffer::new(vec![0x53, 0x05, 0xaa, 0xbb]), 0x53).err(),
            Some(Error::SizeError)
        );
        // Too short to hold a tag and a length at all.
        assert_eq!(Tlv::parse(&[0x53]).err(), Some(Error::SizeError));
        assert_eq!(Tlv::parse(&[]).err(), Some(Error::SizeError));
    }

    #[test]
    fn parse_single_checks_the_tag() {
        let object = Buffer::new(vec![0x53, 0x02, 0xaa, 0xbb]);
        assert_eq!(
            Tlv::parse_single(object.clone(), 0x53).map(|value| value.to_vec()),
            Ok(vec![0xaa, 0xbb])
        );
        assert_eq!(
            Tlv::parse_single(object, 0x70).err(),
            Some(Error::GenericError)
        );
    }
}
