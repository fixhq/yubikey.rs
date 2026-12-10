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

use std::marker::PhantomData;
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
    pub(crate) fn from_object(data: Buffer) -> Result<Self> {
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

    /// Does this metadata hold no items?
    pub(crate) fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Write metadata
    pub(crate) fn write(&self, txn: &Transaction<'_>) -> Result<()> {
        if self.inner.len() > ITEMS_MAX {
            return Err(Error::GenericError);
        }

        if self.inner.is_empty() {
            return Self::delete(txn);
        }

        let mut buf = Zeroizing::new(vec![0u8; CB_OBJ_MAX]);
        let mut object = TlvWriter::new(&mut buf);
        object.write(T::tag(), &self.inner)?;

        txn.save_object(T::obj_id(), object.written())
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

    /// Set, replace or remove a metadata item.
    ///
    /// An empty `item` removes the tag. Otherwise the item takes the place of
    /// the existing one with that tag, or is appended if there is none. The
    /// order of the other items is kept.
    ///
    /// The metadata is rebuilt from its parsed items rather than patched in
    /// place, so every length is taken from the TLV parser. Metadata that does
    /// not parse is refused with an error and left as it was, instead of being
    /// edited at offsets taken from its own, possibly wrong, length fields.
    /// If the same tag occurs more than once, all of its occurrences are
    /// replaced by the one new item, so no stale copy stays behind.
    pub(crate) fn set_item(&mut self, tag: u8, item: &[u8]) -> Result<()> {
        // Built with the full object capacity up front, like `inner`, so
        // adding items never reallocates and leaves an unwiped copy of
        // protected data in freed memory.
        let mut updated = Zeroizing::new(Vec::with_capacity(CB_OBJ_MAX));
        let mut placed = false;

        let mut data = &self.inner[..];

        while !data.is_empty() {
            let (remaining, tlv) = Tlv::parse(data)?;
            data = remaining;

            if tlv.tag != tag {
                append_item(&mut updated, tlv.tag, tlv.value)?;
            } else if !placed {
                // The new item goes where the first old one was.
                placed = true;

                if !item.is_empty() {
                    append_item(&mut updated, tag, item)?;
                }
            }
        }

        if !placed && !item.is_empty() {
            append_item(&mut updated, tag, item)?;
        }

        // The previous buffer is wiped when it is dropped here.
        self.inner = updated;

        Ok(())
    }
}

/// Largest set of items that can be stored: the biggest object the device
/// holds, less the header that wraps the items when they are written.
const ITEMS_MAX: usize = CB_OBJ_MAX - CB_OBJ_TAG_MAX;

/// Appends one TLV to `buffer`, refusing to grow it past [`ITEMS_MAX`], so
/// metadata that could not be written is refused when it is built.
fn append_item(buffer: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<()> {
    let start = buffer.len();
    let end = tlv_size(value.len())
        .and_then(|item| start.checked_add(item))
        .filter(|&end| end <= ITEMS_MAX)
        .ok_or(Error::SizeError)?;

    // Within the reserved capacity, so this does not reallocate.
    buffer.resize(end, 0);
    Tlv::write(buffer.get_mut(start..).ok_or(Error::SizeError)?, tag, value)?;

    Ok(())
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
    use super::{AdminData, ITEMS_MAX, ProtectedData, TAG_ADMIN, TAG_PROTECTED};
    use crate::{Buffer, Error, consts::CB_OBJ_MAX};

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

    const TAG_OTHER: u8 = 0x83;

    /// The raw item bytes, to check order and encoding.
    fn raw(data: &ProtectedData) -> Vec<u8> {
        data.inner.to_vec()
    }

    fn protected(items: &[u8]) -> ProtectedData {
        ProtectedData::from_object(object(TAG_PROTECTED, items)).expect("well-formed object")
    }

    #[test]
    fn set_item_appends_to_empty_metadata() {
        let mut data = ProtectedData::default();
        data.set_item(TAG_MGM, &[1, 2, 3]).expect("append");

        assert_eq!(raw(&data), [TAG_MGM, 0x03, 1, 2, 3]);
        assert!(!data.is_empty());
    }

    #[test]
    fn set_item_replaces_in_place_and_keeps_order() {
        let mut data = protected(&[
            TAG_FLAGS, 0x01, 0x01, TAG_MGM, 0x02, 0xaa, 0xbb, TAG_OTHER, 0x01, 0x09,
        ]);

        // Same length, longer, shorter: the item stays between its neighbors.
        for new_value in [&[0xcc, 0xdd][..], &[1, 2, 3, 4, 5], &[7]] {
            data.set_item(TAG_MGM, new_value).expect("replace");

            let mut expected = vec![TAG_FLAGS, 0x01, 0x01, TAG_MGM, new_value.len() as u8];
            expected.extend_from_slice(new_value);
            expected.extend_from_slice(&[TAG_OTHER, 0x01, 0x09]);
            assert_eq!(raw(&data), expected);
        }
    }

    /// 127 bytes takes a one-byte length, 128 a two-byte one, 256 three.
    #[test]
    fn set_item_handles_every_length_form() {
        let mut data = protected(&[TAG_FLAGS, 0x01, 0x01, TAG_OTHER, 0x01, 0x09]);

        for len in [127usize, 128, 255, 256, 127] {
            let value = vec![0x5a; len];
            data.set_item(TAG_MGM, &value).expect("set");

            assert_eq!(data.get_item(TAG_MGM), Ok(&value[..]), "{len} bytes");
            assert_eq!(data.get_item(TAG_FLAGS), Ok(&[0x01][..]));
            assert_eq!(data.get_item(TAG_OTHER), Ok(&[0x09][..]));
        }
    }

    #[test]
    fn set_item_with_an_empty_value_removes_the_item() {
        let mut data = protected(&[TAG_FLAGS, 0x01, 0x01, TAG_MGM, 0x02, 0xaa, 0xbb]);

        data.set_item(TAG_MGM, &[]).expect("remove");
        assert_eq!(raw(&data), [TAG_FLAGS, 0x01, 0x01]);

        // Removing something that is not there changes nothing.
        data.set_item(TAG_MGM, &[]).expect("remove again");
        assert_eq!(raw(&data), [TAG_FLAGS, 0x01, 0x01]);

        data.set_item(TAG_FLAGS, &[]).expect("remove last item");
        assert!(data.is_empty());
    }

    /// A second copy of the tag must not survive: after a removal it would
    /// become the value `get_item` returns.
    #[test]
    fn set_item_leaves_no_duplicate_of_the_tag() {
        let duplicated = [
            TAG_MGM, 0x01, 0x11, TAG_FLAGS, 0x01, 0x01, TAG_MGM, 0x01, 0x22,
        ];

        let mut data = protected(&duplicated);
        data.set_item(TAG_MGM, &[0x33]).expect("replace");
        assert_eq!(raw(&data), [TAG_MGM, 0x01, 0x33, TAG_FLAGS, 0x01, 0x01]);

        let mut data = protected(&duplicated);
        data.set_item(TAG_MGM, &[]).expect("remove");
        assert_eq!(raw(&data), [TAG_FLAGS, 0x01, 0x01]);
        assert_eq!(data.get_item(TAG_MGM), Err(Error::GenericError));
    }

    /// Metadata whose own length fields are wrong is refused and left alone.
    #[test]
    fn set_item_refuses_malformed_metadata() {
        // The second item claims 9 bytes; 1 follows.
        let malformed = [TAG_FLAGS, 0x01, 0x01, TAG_OTHER, 0x09, 0xaa];
        let mut data = protected(&malformed);

        assert_eq!(data.set_item(TAG_MGM, &[1, 2, 3]), Err(Error::SizeError));
        assert_eq!(data.set_item(TAG_FLAGS, &[]), Err(Error::SizeError));
        assert_eq!(raw(&data), malformed);
    }

    #[test]
    fn set_item_refuses_to_outgrow_the_object() {
        let mut data = protected(&[TAG_FLAGS, 0x01, 0x01]);

        // Largest value that still fits next to the 3-byte flags item, with
        // its own 4-byte header.
        let fits = vec![0u8; ITEMS_MAX - 3 - 4];
        data.set_item(TAG_MGM, &fits).expect("fits exactly");
        assert_eq!(raw(&data).len(), ITEMS_MAX);

        let too_big = vec![0u8; ITEMS_MAX - 3 - 4 + 1];
        assert_eq!(data.set_item(TAG_MGM, &too_big), Err(Error::SizeError));
        // The failed attempt changed nothing.
        assert_eq!(data.get_item(TAG_MGM), Ok(&fits[..]));
    }

    /// The buffer keeps its full reserved capacity, so later growth does not
    /// reallocate and strand a copy of protected data.
    #[test]
    fn set_item_keeps_the_reserved_capacity() {
        let mut data = protected(&[TAG_FLAGS, 0x01, 0x01]);
        data.set_item(TAG_MGM, &[0x42; 24]).expect("set");

        assert!(data.inner.capacity() >= CB_OBJ_MAX);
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
