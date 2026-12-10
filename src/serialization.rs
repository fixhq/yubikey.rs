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

use crate::{Buffer, Error, ObjectId, Result, consts::CB_OBJ_TAG_MIN};

pub const OBJ_DISCOVERY: u32 = 0x7e;

// TODO(tarcieri): refactor these into better serializers/message builders

/// A Type-Length-Value object that has been parsed from a buffer.
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) value: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// Parses a `Tlv` from a buffer, returning the remainder of the buffer.
    pub(crate) fn parse(buffer: &'a [u8]) -> Result<(&'a [u8], Self)> {
        if buffer.len() < CB_OBJ_TAG_MIN || !has_valid_length(&buffer[1..], buffer.len() - 1) {
            return Err(Error::SizeError);
        }

        let tag = buffer[0];
        let mut len = 0;
        let offset = 1 + get_length(&buffer[1..], &mut len);
        let buffer = buffer.get(offset..).ok_or(Error::SizeError)?;

        if buffer.len() >= len {
            let (value, buffer) = buffer.split_at(len);
            Ok((buffer, Tlv { tag, value }))
        } else {
            Err(Error::SizeError)
        }
    }

    /// Takes a [`Buffer`] containing a single `Tlv` with the given tag, and returns a
    /// `Buffer` containing only the value part of the `Tlv`.
    pub(crate) fn parse_single(mut buffer: Buffer, tag: u8) -> Result<Buffer> {
        if buffer.len() < CB_OBJ_TAG_MIN || !has_valid_length(&buffer[1..], buffer.len() - 1) {
            return Err(Error::SizeError);
        }

        if tag != buffer[0] {
            return Err(Error::GenericError);
        };

        let mut len = 0;
        let offset = 1 + get_length(&buffer[1..], &mut len);

        // `len` is device-declared; guard against a length that overshoots the
        // buffer before `copy_within` panics (mirrors the check in `parse`).
        let end = offset.checked_add(len).ok_or(Error::SizeError)?;
        if end > buffer.len() {
            return Err(Error::SizeError);
        }

        buffer.copy_within(offset..end, 0);
        buffer.truncate(len);
        Ok(buffer)
    }

    /// Writes a TLV to the given buffer.
    pub(crate) fn write(buffer: &mut [u8], tag: u8, value: &[u8]) -> Result<usize> {
        if buffer.len() < CB_OBJ_TAG_MIN {
            return Err(Error::SizeError);
        }
        buffer[0] = tag;

        let offset = 1 + set_length(&mut buffer[1..], value.len())?;

        if buffer.len() < offset + value.len() {
            return Err(Error::SizeError);
        }
        buffer[offset..offset + value.len()].copy_from_slice(value);

        Ok(offset + value.len())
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
        if buffer.len() < CB_OBJ_TAG_MIN {
            return Err(Error::SizeError);
        }
        buffer[0] = tag;

        let offset = 1 + set_length(&mut buffer[1..], length)?;

        if buffer.len() < offset + length {
            return Err(Error::SizeError);
        }
        value(&mut buffer[offset..offset + length])?;

        Ok(offset + length)
    }
}

/// Largest length the two-byte long form (`82 xx xx`) can express.
const LENGTH_MAX: usize = 0xffff;

/// Set length
///
/// Lengths above [`LENGTH_MAX`] are refused with [`Error::SizeError`] rather
/// than written with their upper bits dropped.
pub(crate) fn set_length(buffer: &mut [u8], length: usize) -> Result<usize> {
    if length > LENGTH_MAX {
        return Err(Error::SizeError);
    }

    if length < 0x80 {
        if buffer.is_empty() {
            Err(Error::SizeError)
        } else {
            buffer[0] = length as u8;
            Ok(1)
        }
    } else if length < 0x100 {
        if buffer.len() < 2 {
            Err(Error::SizeError)
        } else {
            buffer[0] = 0x81;
            buffer[1] = length as u8;
            Ok(2)
        }
    } else if buffer.len() < 3 {
        Err(Error::SizeError)
    } else {
        buffer[0] = 0x82;
        buffer[1] = ((length >> 8) & 0xff) as u8;
        buffer[2] = (length & 0xff) as u8;
        Ok(3)
    }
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

/// Parse length tag, returning the size of the length tag itself as the
/// returned value, and setting the len parameter to the parsed length.
pub(crate) fn get_length(buffer: &[u8], len: &mut usize) -> usize {
    // This is not valid ASN.1 (0x80 is the indefinite length marker).
    // See comment in key::generate for more context.
    if buffer.is_empty() {
        return 0;
    }
    if buffer[0] < 0x81 {
        *len = buffer[0] as usize;
        1
    } else if (buffer[0] & 0x7f) == 1 {
        if buffer.len() < 2 {
            return 0;
        }
        *len = buffer[1] as usize;
        2
    } else if (buffer[0] & 0x7f) == 2 {
        if buffer.len() < 3 {
            return 0;
        }
        let tmp = buffer[1] as usize;
        *len = (tmp << 8) + buffer[2] as usize;
        3
    } else {
        0
    }
}

/// Is length valid?
pub(crate) fn has_valid_length(buffer: &[u8], len: usize) -> bool {
    if buffer.is_empty() {
        return false;
    }
    (buffer[0] < 0x81 && len > 0)
        || ((buffer[0] & 0x7f) == 1 && len > 1)
        || ((buffer[0] & 0x7f == 2) && (len > 2))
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
    let id = object_id.to_be_bytes();

    let header: &[u8] = if object_id == OBJ_DISCOVERY {
        &[0x5c, 1, id[3]]
    } else if (0x01_0000..=0xff_ffff).contains(&object_id) {
        &[0x5c, 3, id[1], id[2], id[3]]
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
    use super::{OBJ_DISCOVERY, Tlv, get_length, get_length_size, set_length, set_object};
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

            let mut parsed = 0;
            assert_eq!(get_length(&buffer[..written], &mut parsed), written);
            assert_eq!(parsed, length);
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
