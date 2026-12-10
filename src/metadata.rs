//! YubiKey Device Metadata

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

use std::{iter, marker::PhantomData};
use zeroize::Zeroizing;

use crate::{
    Buffer, Error, Result,
    consts::{CB_OBJ_MAX, CB_OBJ_TAG_MAX},
    serialization::*,
    transaction::Transaction,
};

const TAG_ADMIN: u8 = 0x80;
const TAG_PROTECTED: u8 = 0x88;
pub const OBJ_ADMIN_DATA: u32 = 0x005f_ff00;
pub const OBJ_PRINTED: u32 = 0x005f_c109;

pub(crate) trait MetadataType: private::Sealed {}

/// A type variable corresponding to PIN-protected metadata.
pub(crate) enum Protected {}
impl MetadataType for Protected {}

/// A type variable corresponding to administrative metadata.
pub(crate) enum Admin {}
impl MetadataType for Admin {}

/// Metadata stored in a YubiKey.
pub(crate) struct Metadata<T: MetadataType> {
    inner: Buffer,
    _marker: PhantomData<T>,
}

/// PIN-protected metadata stored in a YubiKey.
pub(crate) type ProtectedData = Metadata<Protected>;
/// Administrative metadata stored in a YubiKey.
pub(crate) type AdminData = Metadata<Admin>;

impl<T: MetadataType> Default for Metadata<T> {
    fn default() -> Self {
        // Reserve the maximum object size up front so `set_item` growth never
        // reallocates and leaves unwiped copies of protected secrets on the heap.
        Metadata {
            inner: Zeroizing::new(Vec::with_capacity(CB_OBJ_MAX)),
            _marker: PhantomData,
        }
    }
}

impl<T: MetadataType> Metadata<T> {
    /// Read metadata.
    ///
    /// Fails if the object is missing, empty or malformed.
    pub(crate) fn read(txn: &Transaction<'_>) -> Result<Self> {
        Self::from_object(txn.fetch_object(T::obj_id())?)
    }

    /// Read metadata that is about to be modified and written back.
    ///
    /// A missing or empty object is a normal state (nothing has been stored
    /// yet) and yields empty metadata. Every other failure (not authenticated,
    /// transport error, malformed object) is returned: starting from a blank
    /// blob in those cases and writing it back would erase whatever the
    /// object holds.
    pub(crate) fn read_or_empty(txn: &Transaction<'_>) -> Result<Self> {
        match txn.fetch_object(T::obj_id()) {
            Ok(data) if data.is_empty() => Ok(Self::default()),
            Ok(data) => Self::from_object(data),
            Err(Error::NotFound) => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Parse the contents of the metadata data object.
    fn from_object(data: Buffer) -> Result<Self> {
        let parsed = Tlv::parse_single(data, T::tag())?;

        // Copy into a buffer pre-sized to the maximum object size so a later
        // `set_item` growth never reallocates, which would strand an unwiped
        // copy of the protected metadata (e.g. the PIN-protected MGM key) in
        // freed heap. `parsed` is `Zeroizing` and is wiped when dropped here.
        let mut inner = Zeroizing::new(Vec::with_capacity(CB_OBJ_MAX));
        inner.extend_from_slice(&parsed);

        Ok(Metadata {
            inner,
            _marker: PhantomData,
        })
    }

    /// Write metadata
    pub(crate) fn write(&self, txn: &Transaction<'_>) -> Result<()> {
        if self.inner.len() > CB_OBJ_MAX - CB_OBJ_TAG_MAX {
            return Err(Error::GenericError);
        }

        if self.inner.is_empty() {
            return Self::delete(txn);
        }

        let mut buf = Zeroizing::new(vec![0u8; CB_OBJ_MAX]);
        let len = Tlv::write(&mut buf, T::tag(), &self.inner)?;

        txn.save_object(T::obj_id(), &buf[..len])
    }

    /// Delete metadata
    pub(crate) fn delete(txn: &Transaction<'_>) -> Result<()> {
        txn.save_object(T::obj_id(), &[])
    }

    /// Get metadata item
    pub(crate) fn get_item(&self, tag: u8) -> Result<&[u8]> {
        let mut data = &self.inner[..];

        while !data.is_empty() {
            let (remaining, tlv) = Tlv::parse(data)?;
            data = remaining;

            if tlv.tag == tag {
                // found tag
                return Ok(tlv.value);
            }
        }

        Err(Error::GenericError)
    }

    /// Set metadata item
    pub(crate) fn set_item(&mut self, tag: u8, item: &[u8]) -> Result<()> {
        let mut cb_temp: usize = 0;
        let mut tag_temp: u8 = 0;
        let mut cb_len: usize = 0;

        let mut offset = 0;

        while offset < self.inner.len() {
            tag_temp = self.inner[offset];
            offset += 1;

            cb_len = get_length(&self.inner[offset..], &mut cb_temp);
            offset += cb_len;

            if tag_temp == tag {
                break;
            }

            offset += cb_temp;

            // `cb_temp` is a device-declared length; a value that overshoots the
            // buffer must not be allowed to push `offset` past the end.
            if offset > self.inner.len() {
                return Err(Error::GenericError);
            }
        }

        if tag_temp != tag {
            if item.is_empty() {
                // We've been asked to delete an existing item that isn't in the blob
                return Ok(());
            }

            // We did not find an existing tag, append. A well-formed scan must
            // have consumed exactly the whole buffer; anything else means the
            // device-supplied metadata was malformed.
            if offset != self.inner.len() {
                return Err(Error::GenericError);
            }
            self.inner.extend(iter::repeat_n(
                0,
                1 + get_length_size(item.len()) + item.len(),
            ));
            Tlv::write(&mut self.inner[offset..], tag, item)?;

            return Ok(());
        }

        // Found tag

        // `cb_temp` is the device-declared value length; ensure the value
        // actually fits in the remaining buffer before indexing with it.
        let value_end = offset.checked_add(cb_temp).ok_or(Error::GenericError)?;
        if value_end > self.inner.len() {
            return Err(Error::GenericError);
        }

        // Check length, if it matches, overwrite
        if cb_temp == item.len() {
            self.inner[offset..offset + item.len()].copy_from_slice(item);
            return Ok(());
        }

        // Length doesn't match, expand/shrink to fit
        let next_offset = offset + cb_temp;
        // Must be signed to have negative offsets
        let cb_moved: isize = (item.len() as isize - cb_temp as isize)
            + if item.is_empty() {
                // For tag, if deleting
                -1
            } else {
                get_length_size(item.len()) as isize
            }
            // Accounts for different length encoding
            - cb_len as isize;

        // If length would cause buffer overflow or underflow, return error
        let new_len = self.inner.len() as isize + cb_moved;
        if new_len < 0 || new_len as usize > CB_OBJ_MAX {
            return Err(Error::GenericError);
        }

        // Move remaining data
        let orig_len = self.inner.len();
        if cb_moved > 0 {
            self.inner.extend(iter::repeat_n(0, cb_moved as usize));
        }
        self.inner.copy_within(
            next_offset..orig_len,
            (next_offset as isize + cb_moved) as usize,
        );
        self.inner
            .resize((orig_len as isize + cb_moved) as usize, 0);

        // Re-encode item and insert
        if !item.is_empty() {
            offset -= cb_len;
            offset += set_length(&mut self.inner[offset..], item.len())?;
            self.inner[offset..offset + item.len()].copy_from_slice(item);
        }

        Ok(())
    }
}

/// Get the size of a length tag for the given length
fn get_length_size(length: usize) -> usize {
    if length < 0x80 {
        1
    } else if length < 0x100 {
        2
    } else {
        3
    }
}

mod private {
    use super::*;
    pub trait Sealed {
        fn tag() -> u8;
        fn obj_id() -> u32;
    }
    impl Sealed for Protected {
        fn tag() -> u8 {
            TAG_PROTECTED
        }
        fn obj_id() -> u32 {
            OBJ_PRINTED
        }
    }
    impl Sealed for Admin {
        fn tag() -> u8 {
            TAG_ADMIN
        }
        fn obj_id() -> u32 {
            OBJ_ADMIN_DATA
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AdminData, ProtectedData, TAG_ADMIN, TAG_PROTECTED};
    use crate::{Buffer, Error};

    const TAG_FLAGS: u8 = 0x81;
    const TAG_MGM: u8 = 0x89;

    /// Wraps `items` in the outer TLV a metadata data object is stored in.
    fn object(tag: u8, items: &[u8]) -> Buffer {
        let mut bytes = vec![tag, items.len() as u8];
        bytes.extend_from_slice(items);
        Buffer::new(bytes)
    }

    #[test]
    fn from_object_parses_items() {
        let data = ProtectedData::from_object(object(
            TAG_PROTECTED,
            &[TAG_FLAGS, 0x01, 0x00, TAG_MGM, 0x03, 0xaa, 0xbb, 0xcc],
        ))
        .expect("well-formed object");

        assert_eq!(data.get_item(TAG_FLAGS), Ok(&[0x00][..]));
        assert_eq!(data.get_item(TAG_MGM), Ok(&[0xaa, 0xbb, 0xcc][..]));
    }

    #[test]
    fn from_object_rejects_wrong_outer_tag() {
        let result = AdminData::from_object(object(TAG_PROTECTED, &[TAG_FLAGS, 0x01, 0x00]));
        assert_eq!(result.err(), Some(Error::GenericError));

        let result = ProtectedData::from_object(object(TAG_ADMIN, &[TAG_FLAGS, 0x01, 0x00]));
        assert_eq!(result.err(), Some(Error::GenericError));
    }

    #[test]
    fn from_object_rejects_truncated_object() {
        // Outer TLV declares 8 bytes but only 3 follow.
        let truncated = Buffer::new(vec![TAG_PROTECTED, 0x08, TAG_FLAGS, 0x01, 0x00]);
        assert_eq!(
            ProtectedData::from_object(truncated).err(),
            Some(Error::SizeError)
        );
    }

    #[test]
    fn default_has_no_items() {
        let data = ProtectedData::default();
        assert_eq!(data.get_item(TAG_MGM), Err(Error::GenericError));
    }

    /// Adding the management key to existing protected data must keep the
    /// items that were already there.
    #[test]
    fn set_item_keeps_existing_items() {
        let mut data = ProtectedData::from_object(object(TAG_PROTECTED, &[TAG_FLAGS, 0x01, 0x01]))
            .expect("well-formed object");

        data.set_item(TAG_MGM, &[1, 2, 3]).expect("append item");

        assert_eq!(data.get_item(TAG_FLAGS), Ok(&[0x01][..]));
        assert_eq!(data.get_item(TAG_MGM), Ok(&[1, 2, 3][..]));
    }
}
