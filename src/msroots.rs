//! PKCS#7 formatted certificate store for enterprise trusted roots.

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

use crate::{
    Buffer, Error, Result, YubiKey,
    consts::{CB_OBJ_MAX, CB_OBJ_TAG_MAX},
    serialization::*,
};

const OBJ_MSROOTS1: u32 = 0x005f_ff11;
const OBJ_MSROOTS2: u32 = 0x005f_ff12;
const OBJ_MSROOTS3: u32 = 0x005f_ff13;
const OBJ_MSROOTS4: u32 = 0x005f_ff14;
const OBJ_MSROOTS5: u32 = 0x005f_ff15;

/// The objects an `msroots` file is spread over, in order.
const OBJECTS: [u32; 5] = [
    OBJ_MSROOTS1,
    OBJ_MSROOTS2,
    OBJ_MSROOTS3,
    OBJ_MSROOTS4,
    OBJ_MSROOTS5,
];

/// Most file content one object holds.
const CHUNK: usize = CB_OBJ_MAX - CB_OBJ_TAG_MAX;

const TAG_MSROOTS_END: u8 = 0x82;
const TAG_MSROOTS_MID: u8 = 0x83;

/// PKCS#7-formatted certificate store for enterprise trust roots.
///
/// The `msroots` file contains a bag of certificates with empty content and
/// an empty signature, allowing an enterprise root certificate truststore to
/// be written to and read from a YubiKey.
///
/// For more information, see:
/// <https://docs.microsoft.com/en-us/windows-hardware/drivers/smartcard/developer-guidelines#-interoperability-with-msroots>
pub struct MsRoots(Vec<u8>);

impl MsRoots {
    /// Wrap the contents of an `msroots` file.
    pub fn new(msroots: impl AsRef<[u8]>) -> Self {
        MsRoots(msroots.as_ref().into())
    }

    /// Read `msroots` file from YubiKey.
    ///
    /// Returns `Ok(None)` if no file is stored. A file that is stored but
    /// incomplete or malformed is [`Error::InvalidObject`], not `None`.
    pub fn read(yubikey: &mut YubiKey) -> Result<Option<Self>> {
        let txn = yubikey.begin_transaction()?;

        // The file is spread over up to five objects, read in order.
        // Fetched one at a time: reading stops at the end chunk.
        Self::assemble(OBJECTS.iter().map(|&object_id| txn.fetch_object(object_id)))
    }

    /// Joins the chunks of an `msroots` file.
    ///
    /// `objects` yields the result of fetching each object in turn. Every
    /// chunk but the last is tagged "more follows"; the last is tagged "end".
    /// Reading stops at the end chunk.
    fn assemble(objects: impl IntoIterator<Item = Result<Buffer>>) -> Result<Option<Self>> {
        let mut data = Vec::with_capacity(CB_OBJ_MAX);

        for (index, object) in objects.into_iter().enumerate() {
            let first = index == 0;

            let object = match object {
                Ok(object) => object,
                // Nothing in the first object: no file is stored.
                Err(Error::NotFound) if first => return Ok(None),
                // A later object is missing: the file stops mid-way.
                Err(Error::NotFound) => return Err(Error::InvalidObject),
                Err(e) => return Err(e),
            };

            // A cleared object comes back empty.
            if object.is_empty() {
                return if first {
                    Ok(None)
                } else {
                    Err(Error::InvalidObject)
                };
            }

            let (rest, tlv) = Tlv::parse(&object).map_err(|_| Error::InvalidObject)?;

            if !rest.is_empty() {
                return Err(Error::InvalidObject);
            }

            data.extend_from_slice(tlv.value);

            match tlv.tag {
                TAG_MSROOTS_END => return Ok(Some(MsRoots::new(&data))),
                TAG_MSROOTS_MID => (),
                _ => return Err(Error::InvalidObject),
            }
        }

        // Every object said "more follows", including the last one there is.
        Err(Error::InvalidObject)
    }

    /// Write `msroots` file to YubiKey
    pub fn write(&self, yubikey: &mut YubiKey) -> Result<()> {
        let txn = yubikey.begin_transaction()?;

        if self.0.is_empty() {
            return txn.save_object(OBJ_MSROOTS1, &[]);
        }

        let mut buf = [0u8; CB_OBJ_MAX];

        for ((tag, piece), object_id) in Self::pieces(&self.0)?.into_iter().zip(OBJECTS) {
            let mut object = TlvWriter::new(&mut buf);
            object.write(tag, piece)?;
            txn.save_object(object_id, object.written())?;
        }

        Ok(())
    }

    /// Splits file content into the tagged pieces that go into the objects:
    /// "more follows" for every piece but the last, "end" for the last.
    ///
    /// Content that fills its last object exactly is followed by an empty end
    /// piece, as yubico-piv-tool writes it. Content that needs more objects
    /// than there are is [`Error::SizeError`].
    fn pieces(data: &[u8]) -> Result<Vec<(u8, &[u8])>> {
        let mut pieces: Vec<&[u8]> = data.chunks(CHUNK).collect();

        if data.len().is_multiple_of(CHUNK) {
            pieces.push(&[]);
        }

        if pieces.len() > OBJECTS.len() {
            return Err(Error::SizeError);
        }

        let (end, more) = pieces.split_last().ok_or(Error::SizeError)?;

        Ok(more
            .iter()
            .map(|piece| (TAG_MSROOTS_MID, *piece))
            .chain([(TAG_MSROOTS_END, *end)])
            .collect())
    }
}

impl AsRef<[u8]> for MsRoots {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::MsRoots;
    use crate::{Buffer, Error, Result};

    fn chunk(tag: u8, value: &[u8]) -> Result<Buffer> {
        let mut object = vec![tag, value.len() as u8];
        object.extend_from_slice(value);
        Ok(Buffer::new(object))
    }

    fn assemble(objects: Vec<Result<Buffer>>) -> Result<Option<Vec<u8>>> {
        MsRoots::assemble(objects).map(|file| file.map(|file| file.as_ref().to_vec()))
    }

    /// Writes `data` as its pieces and reads them back.
    fn round_trip(data: &[u8]) -> (usize, Result<Option<Vec<u8>>>) {
        let pieces = MsRoots::pieces(data).expect("fits");
        let objects = pieces
            .iter()
            .map(|&(tag, piece)| {
                let mut object = vec![0u8; piece.len() + 4];
                let len = crate::serialization::Tlv::write(&mut object, tag, piece).expect("fits");
                object.truncate(len);
                Ok(Buffer::new(object))
            })
            .collect();

        (pieces.len(), assemble(objects))
    }

    #[test]
    fn content_is_split_into_pieces_that_read_back() {
        use super::CHUNK;

        // (content length, number of objects it takes)
        for (len, objects) in [
            (1, 1),
            (CHUNK - 1, 1),
            // Filling an object exactly adds an empty end piece.
            (CHUNK, 2),
            (CHUNK + 1, 2),
            (4 * CHUNK + 7, 5),
            (5 * CHUNK - 1, 5),
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let (count, read_back) = round_trip(&data);

            assert_eq!(count, objects, "{len} bytes");
            assert_eq!(read_back, Ok(Some(data)), "{len} bytes");
        }
    }

    #[test]
    fn content_too_large_for_five_objects_is_refused() {
        use super::CHUNK;

        assert_eq!(
            MsRoots::pieces(&vec![0u8; 5 * CHUNK]).err(),
            Some(Error::SizeError)
        );
    }

    const MORE: u8 = 0x83;
    const END: u8 = 0x82;

    #[test]
    fn no_file_stored() {
        assert_eq!(assemble(vec![Err(Error::NotFound)]), Ok(None));
        assert_eq!(assemble(vec![Ok(Buffer::new(vec![]))]), Ok(None));
    }

    #[test]
    fn chunks_are_joined_up_to_the_end_chunk() {
        assert_eq!(
            assemble(vec![chunk(END, &[1, 2, 3])]),
            Ok(Some(vec![1, 2, 3]))
        );

        assert_eq!(
            assemble(vec![
                chunk(MORE, &[1, 2]),
                chunk(MORE, &[3]),
                chunk(END, &[4, 5]),
                // Left over from an older, longer file: not read.
                chunk(END, &[9, 9]),
            ]),
            Ok(Some(vec![1, 2, 3, 4, 5]))
        );
    }

    /// A file that stops mid-way or is damaged is an error, not "no file".
    #[test]
    fn incomplete_or_damaged_file_is_refused() {
        for objects in [
            // "More follows", then nothing.
            vec![chunk(MORE, &[1, 2]), Err(Error::NotFound)],
            vec![chunk(MORE, &[1, 2]), Ok(Buffer::new(vec![]))],
            // Every object says "more follows".
            vec![chunk(MORE, &[1]), chunk(MORE, &[2])],
            // Unknown tag.
            vec![chunk(0x84, &[1, 2])],
            // Length runs past the data, and bytes after the chunk.
            vec![Ok(Buffer::new(vec![END, 0x05, 0x01]))],
            vec![Ok(Buffer::new(vec![END, 0x01, 0x01, 0x00]))],
        ] {
            assert_eq!(assemble(objects), Err(Error::InvalidObject));
        }
    }

    /// A read failure is reported as what it is.
    #[test]
    fn read_failure_is_passed_on() {
        assert_eq!(
            assemble(vec![Err(Error::AuthenticationError)]),
            Err(Error::AuthenticationError)
        );
        assert_eq!(
            assemble(vec![chunk(MORE, &[1]), Err(Error::GenericError)]),
            Err(Error::GenericError)
        );
    }
}
