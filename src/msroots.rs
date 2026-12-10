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
#[allow(dead_code)]
const OBJ_MSROOTS2: u32 = 0x005f_ff12;
#[allow(dead_code)]
const OBJ_MSROOTS3: u32 = 0x005f_ff13;
#[allow(dead_code)]
const OBJ_MSROOTS4: u32 = 0x005f_ff14;
const OBJ_MSROOTS5: u32 = 0x005f_ff15;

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
        Self::assemble((OBJ_MSROOTS1..=OBJ_MSROOTS5).map(|object_id| txn.fetch_object(object_id)))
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
        let mut buf = [0u8; CB_OBJ_MAX];
        let mut offset: usize;
        let mut data_offset: usize = 0;
        let mut data_chunk: usize;
        let data = &self.0;
        let data_len = data.len();

        let txn = yubikey.begin_transaction()?;

        if data_len == 0 {
            return txn.save_object(OBJ_MSROOTS1, &[]);
        }

        // Calculate number of objects required to store blob
        let n_objs: usize = (data_len / (CB_OBJ_MAX - CB_OBJ_TAG_MAX)) + 1;

        if n_objs > 5 {
            return Err(Error::SizeError);
        }

        for i in 0..n_objs {
            offset = 0;

            data_chunk = if CB_OBJ_MAX - CB_OBJ_TAG_MAX < data_len - data_offset {
                CB_OBJ_MAX - CB_OBJ_TAG_MAX
            } else {
                data_len - data_offset
            };

            offset += Tlv::write(
                &mut buf,
                if i == n_objs - 1 {
                    TAG_MSROOTS_END
                } else {
                    TAG_MSROOTS_MID
                },
                &data[data_offset..(data_offset + data_chunk)],
            )?;

            txn.save_object(OBJ_MSROOTS1 + i as u32, &buf[..offset])?;

            data_offset += data_chunk;
        }

        Ok(())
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
