//! Management Key (MGM) for authenticating to the YubiKey management applet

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

// Device data is parsed and requests are built here, so indexing and unchecked
// arithmetic are not allowed. (The unit tests are exempt.)
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use crate::{
    Error, Result, YubiKey,
    consts::{TAG_ADMIN_FLAGS_1, TAG_ADMIN_SALT, TAG_PROTECTED_MGM},
    metadata::{AdminData, ProtectedData},
    piv::{ManagementSlotId, SlotAlgorithmId},
    transaction::Transaction,
};
use bitflags::bitflags;
use cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, Key, KeyInit, KeySizeUser, common::Generate,
    typenum::Unsigned,
};
use log::error;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(feature = "untested")]
use {
    crate::{
        Buffer, Version,
        consts::{
            CB_BUF_MAX, TAG_AUTO_EJECT_TIMEOUT, TAG_CHALRESP_TIMEOUT, TAG_CONFIG_LOCK,
            TAG_DEVICE_FLAGS, TAG_FORM_FACTOR, TAG_NFC_ENABLED, TAG_NFC_SUPPORTED, TAG_REBOOT,
            TAG_SERIAL, TAG_UNLOCK, TAG_USB_ENABLED, TAG_USB_SUPPORTED, TAG_VERSION,
        },
        serialization::{Tlv, TlvWriter},
    },
    zeroize::Zeroizing,
};

/// YubiKey MGMT Applet Name
#[cfg(feature = "untested")]
pub(crate) const APPLET_NAME: &str = "YubiKey MGMT";

/// MGMT Applet ID.
///
/// <https://developers.yubico.com/PIV/Introduction/Admin_access.html>
#[cfg(feature = "untested")]
pub(crate) const APPLET_ID: &[u8] = &[0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17];

pub(crate) const ADMIN_FLAGS_1_PROTECTED_MGM: u8 = 0x02;

/// The factory default MGM key (used as an AES-192 key)
const DEFAULT_MGM_KEY: [u8; 24] = [
    1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
];

/// Algorithm identifier a device reports for a Triple-DES management key.
///
/// 3DES is recognized so it can be refused by name; this library cannot
/// authenticate with it.
const ALGO_3DES: u8 = 0x03;

/// Management Key (MGM) key types (manual/derived/protected).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MgmType {
    /// Manual
    Manual = 0,

    /// Derived from the PIN. Reported so a device set up this way can be
    /// recognized; this library cannot derive or use such a key.
    Derived = 1,

    /// Protected
    Protected = 2,
}

/// Management key algorithm identifiers
///
/// Triple-DES is not supported. A device whose management key is 3DES has to
/// be switched to AES with another tool before this library can manage it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MgmAlgorithmId {
    /// AES-128
    Aes128,
    /// AES-192
    Aes192,
    /// AES-256
    Aes256,
}

impl TryFrom<u8> for MgmAlgorithmId {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            // Recognized but refused, as opposed to an unknown identifier.
            ALGO_3DES => {
                error!("the management key uses 3DES, which is not supported; change it to AES");
                Err(Error::NotSupported)
            }
            0x08 => Ok(MgmAlgorithmId::Aes128),
            0x0a => Ok(MgmAlgorithmId::Aes192),
            0x0c => Ok(MgmAlgorithmId::Aes256),
            _ => Err(Error::AlgorithmError),
        }
    }
}

impl From<MgmAlgorithmId> for u8 {
    fn from(id: MgmAlgorithmId) -> u8 {
        match id {
            MgmAlgorithmId::Aes128 => 0x08,
            MgmAlgorithmId::Aes192 => 0x0a,
            MgmAlgorithmId::Aes256 => 0x0c,
        }
    }
}

impl MgmAlgorithmId {
    /// Default management key algorithm on every supported firmware
    /// ([`crate::Version::MIN_SUPPORTED`] and newer).
    const DEFAULT: Self = Self::Aes192;

    /// Looks up the algorithm for the given Yubikey's current management key.
    fn query(txn: &Transaction<'_>) -> Result<Self> {
        match txn.get_metadata(crate::piv::SlotId::Management(ManagementSlotId::Management)) {
            Ok(metadata) => match metadata.algorithm {
                SlotAlgorithmId::Management(alg) => Ok(alg),
                // We specifically queried the management key slot; getting a known
                // non-management algorithm back from the Yubikey is invalid.
                _ => Err(Error::InvalidObject),
            },
            // `Error::AlgorithmError` only occurs when a new algorithm is encountered.
            Err(Error::AlgorithmError) => Err(Error::NotSupported),
            // Raise other errors as-is.
            Err(e) => Err(e),
        }
    }
}

/// Management Key (MGM).
///
/// This key is used to authenticate to the management applet running on
/// a YubiKey in order to perform administrative functions.
///
/// The supported algorithms for MGM keys are AES-128, AES-192 and AES-256.
#[derive(Clone, ZeroizeOnDrop)]
pub struct MgmKey(MgmKeyKind);

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
enum MgmKeyKind {
    Aes128(Key<aes::Aes128>),
    Aes192(Key<aes::Aes192>),
    Aes256(Key<aes::Aes256>),
}

impl MgmKey {
    /// Generates a random MGM key for the given algorithm.
    pub fn generate(alg: MgmAlgorithmId, rng: &mut impl TryCryptoRng) -> Result<Self> {
        let kind = match alg {
            MgmAlgorithmId::Aes128 => {
                Key::<aes::Aes128>::try_generate_from_rng(rng).map(MgmKeyKind::Aes128)
            }
            MgmAlgorithmId::Aes192 => {
                Key::<aes::Aes192>::try_generate_from_rng(rng).map(MgmKeyKind::Aes192)
            }
            MgmAlgorithmId::Aes256 => {
                Key::<aes::Aes256>::try_generate_from_rng(rng).map(MgmKeyKind::Aes256)
            }
        }
        .map_err(|e| {
            error!("RNG failure: {}", e);
            Error::KeyError
        })?;

        Ok(Self(kind))
    }

    /// Generates a random MGM key using the default algorithm of the given YubiKey's
    /// firmware, which is AES-192 on every supported version.
    pub fn generate_for(_yubikey: &YubiKey, rng: &mut impl TryCryptoRng) -> Result<Self> {
        Self::generate(MgmAlgorithmId::DEFAULT, rng)
    }

    /// Parses an MGM key from the given byte slice.
    ///
    /// Returns an error if the slice is an invalid size.
    ///
    /// If `alg` is `None`, the algorithm is selected from the length of the
    /// slice: 16 bytes is AES-128, 24 bytes is AES-192 and 32 bytes is AES-256.
    pub fn from_bytes(bytes: impl AsRef<[u8]>, alg: Option<MgmAlgorithmId>) -> Result<Self> {
        match alg {
            Some(alg) => Self::parse_key(alg, bytes),
            None => match bytes.as_ref().len() {
                16 => Self::parse_key(MgmAlgorithmId::Aes128, bytes),
                24 => Self::parse_key(MgmAlgorithmId::Aes192, bytes),
                32 => Self::parse_key(MgmAlgorithmId::Aes256, bytes),
                _ => Err(Error::ParseError),
            },
        }
    }

    /// Gets the factory default management key for the given YubiKey's firmware
    /// version, which is an AES-192 key on every supported version.
    ///
    /// This key is published by Yubico and is the same on every YubiKey, so it
    /// protects nothing. Use it to authenticate to a new or reset device, then
    /// replace it. There is deliberately no one-call way to put it back on a
    /// device: doing that takes an explicit
    /// `MgmKey::get_default(..)?.set_manual(..)`.
    pub fn get_default(_yubikey: &YubiKey) -> Result<Self> {
        Ok(Self(MgmKeyKind::Aes192(DEFAULT_MGM_KEY.into())))
    }

    /// Get protected management key (MGM)
    pub fn get_protected(yubikey: &mut YubiKey) -> Result<Self> {
        let txn = yubikey.begin_transaction()?;

        let alg = MgmAlgorithmId::query(&txn)?;

        let protected_data = ProtectedData::read(&txn)
            .inspect_err(|e| error!("could not read protected data (err: {:?})", e))?;

        let item = protected_data
            .get_item(TAG_PROTECTED_MGM)
            .inspect_err(|e| error!("could not read protected MGM from metadata (err: {:?})", e))?;

        Self::parse_key(alg, item).map_err(|e| match e {
            Error::SizeError => {
                error!(
                    "protected data contains MGM, but is the wrong size: {} (expected {:?})",
                    item.len(),
                    alg,
                );
                Error::AuthenticationError
            }
            _ => e,
        })
    }

    /// Configures the given YubiKey to use this management key.
    ///
    /// The management key must be stored by the user, and provided when performing key
    /// management operations.
    ///
    /// This will wipe any metadata related to derived and PIN-protected management keys.
    pub fn set_manual(&self, yubikey: &mut YubiKey, require_touch: bool) -> Result<()> {
        let txn = yubikey.begin_transaction()?;

        txn.set_mgm_key(self, require_touch)
            // Log a warning, since the device mgm key is corrupt or we're in a state
            // where we can't set the mgm key.
            .inspect_err(|e| error!("could not set new mgm key, err = {}", e))?;

        // After this point, we've set the mgm key, so the function should succeed,
        // regardless of being able to set the metadata.

        if let Ok(mut admin_data) = AdminData::read(&txn) {
            // Clear the protected mgm key bit.
            if let Ok(item) = admin_data.get_item(TAG_ADMIN_FLAGS_1) {
                let mut flags_1 = [0u8; 1];
                if item.len() == flags_1.len() {
                    flags_1.copy_from_slice(item);
                    flags_1[0] &= !ADMIN_FLAGS_1_PROTECTED_MGM;

                    if let Err(e) = admin_data.set_item(TAG_ADMIN_FLAGS_1, &flags_1) {
                        error!("could not set admin flags item, err = {}", e);
                    }
                } else {
                    error!(
                        "admin data flags are an incorrect size: {} (expected {})",
                        item.len(),
                        flags_1.len()
                    );
                }
            }

            // Remove any existing salt for a derived mgm key.
            if let Err(e) = admin_data.set_item(TAG_ADMIN_SALT, &[]) {
                error!("could not unset derived mgm salt (err = {})", e)
            }

            if let Err(e) = admin_data.write(&txn) {
                error!("could not write admin data, err = {}", e);
            }
        }

        // Clear any prior mgm key from protected data.
        if let Ok(mut protected_data) = ProtectedData::read(&txn) {
            if let Err(e) = protected_data.set_item(TAG_PROTECTED_MGM, &[]) {
                error!("could not clear protected mgm item, err = {:?}", e);
            } else if let Err(e) = protected_data.write(&txn) {
                error!("could not write protected data, err = {:?}", e);
            }
        }

        Ok(())
    }

    /// Configures the given YubiKey to use this as a PIN-protected management key.
    ///
    /// This enables key management operations to be performed with access to the PIN.
    ///
    /// The PIN must already be verified (see [`YubiKey::verify_pin`]) and the current
    /// management key authenticated (see [`YubiKey::authenticate`]). The existing
    /// PIN-protected data is read first so the new key can be added to it. If that
    /// read fails for any reason other than the data not existing yet, the error is
    /// returned and the device's management key is left unchanged.
    pub fn set_protected(&self, yubikey: &mut YubiKey) -> Result<()> {
        let txn = yubikey.begin_transaction()?;

        // Build the new protected data before touching the device key. A read
        // failure here (PIN not verified, transport error, malformed object)
        // must not be mistaken for "no data": writing a fresh blob would erase
        // everything else stored in the PIN-protected object, and by then the
        // device key would already have been replaced.
        let mut protected_data = ProtectedData::read_or_empty(&txn).inspect_err(|e| {
            error!(
                "could not read protected data, mgm key left unchanged (err: {:?})",
                e
            )
        })?;
        protected_data
            .set_item(TAG_PROTECTED_MGM, self.as_ref())
            .inspect_err(|e| error!("could not set protected mgm item, err = {:?}", e))?;

        txn.set_mgm_key(self, false)
            // log a warning, since the device mgm key is corrupt or we're in
            // a state where we can't set the mgm key
            .inspect_err(|e| error!("could not set new protected mgm key, err = {}", e))?;

        // The device management key has now been changed. If persisting it to
        // PIN-protected metadata fails below, surface the error rather than
        // returning Ok: otherwise the caller drops `self` believing the key is
        // recoverable via the PIN, permanently locking the device out of
        // management (recovery would require a full PIV reset). The caller still
        // holds `self` and can retry or fall back to `set_manual`.
        protected_data
            .write(&txn)
            .inspect_err(|e| error!("could not write protected data, err = {:?}", e))?;

        // Set the protected mgm flag in admin data. This is best effort: the
        // key is already stored, and `Config` detects a protected key from the
        // protected data itself. Admin data that cannot be read is left alone
        // rather than replaced.
        match AdminData::read_or_empty(&txn) {
            Ok(mut admin_data) => {
                let mut flags_1 = [0u8; 1];

                if let Ok(item) = admin_data.get_item(TAG_ADMIN_FLAGS_1) {
                    if item.len() == flags_1.len() {
                        flags_1.copy_from_slice(item);
                    } else {
                        error!(
                            "admin data flags are an incorrect size: {} (expected {})",
                            item.len(),
                            flags_1.len()
                        );
                    }
                }

                // remove any existing salt
                if let Err(e) = admin_data.set_item(TAG_ADMIN_SALT, &[]) {
                    error!("could not unset derived mgm salt (err = {})", e)
                }

                flags_1[0] |= ADMIN_FLAGS_1_PROTECTED_MGM;

                if let Err(e) = admin_data.set_item(TAG_ADMIN_FLAGS_1, &flags_1) {
                    error!("could not set admin flags item, err = {}", e);
                } else if let Err(e) = admin_data.write(&txn) {
                    error!("could not write admin data, err = {}", e);
                }
            }
            Err(e) => error!(
                "could not read admin data, protected mgm flag not set, err = {}",
                e
            ),
        }

        Ok(())
    }

    /// Returns the ID used to identify the key algorithm with APDU packets.
    pub fn algorithm_id(&self) -> MgmAlgorithmId {
        match &self.0 {
            MgmKeyKind::Aes128(_) => MgmAlgorithmId::Aes128,
            MgmKeyKind::Aes192(_) => MgmAlgorithmId::Aes192,
            MgmKeyKind::Aes256(_) => MgmAlgorithmId::Aes256,
        }
    }

    /// Returns the key size in bytes.
    pub(crate) fn key_size(&self) -> u8 {
        match &self.0 {
            MgmKeyKind::Aes128(_) => <aes::Aes128 as KeySizeUser>::KeySize::U8,
            MgmKeyKind::Aes192(_) => <aes::Aes192 as KeySizeUser>::KeySize::U8,
            MgmKeyKind::Aes256(_) => <aes::Aes256 as KeySizeUser>::KeySize::U8,
        }
    }

    /// Parses an MGM key from the given byte slice.
    ///
    /// Returns an error if the slice is the wrong size for the algorithm.
    fn parse_key(alg: MgmAlgorithmId, bytes: impl AsRef<[u8]>) -> Result<Self> {
        match alg {
            MgmAlgorithmId::Aes128 => Key::<aes::Aes128>::try_from(bytes.as_ref())
                .map_err(|_| Error::SizeError)
                .map(MgmKeyKind::Aes128),
            MgmAlgorithmId::Aes192 => Key::<aes::Aes192>::try_from(bytes.as_ref())
                .map_err(|_| Error::SizeError)
                .map(MgmKeyKind::Aes192),
            MgmAlgorithmId::Aes256 => Key::<aes::Aes256>::try_from(bytes.as_ref())
                .map_err(|_| Error::SizeError)
                .map(MgmKeyKind::Aes256),
        }
        .map(Self)
    }

    /// Encrypts a block with this key.
    ///
    /// Returns an error if the block is the wrong size.
    fn encrypt_block(&self, block: &mut [u8]) -> Result<()> {
        match &self.0 {
            MgmKeyKind::Aes128(k) => {
                aes::Aes128::new(k).encrypt_block(block.try_into().map_err(|_| Error::SizeError)?)
            }
            MgmKeyKind::Aes192(k) => {
                aes::Aes192::new(k).encrypt_block(block.try_into().map_err(|_| Error::SizeError)?)
            }
            MgmKeyKind::Aes256(k) => {
                aes::Aes256::new(k).encrypt_block(block.try_into().map_err(|_| Error::SizeError)?)
            }
        }
        Ok(())
    }

    /// Decrypts a block with this key.
    ///
    /// Returns an error if the block is the wrong size.
    fn decrypt_block(&self, block: &mut [u8]) -> Result<()> {
        match &self.0 {
            MgmKeyKind::Aes128(k) => {
                aes::Aes128::new(k).decrypt_block(block.try_into().map_err(|_| Error::SizeError)?)
            }
            MgmKeyKind::Aes192(k) => {
                aes::Aes192::new(k).decrypt_block(block.try_into().map_err(|_| Error::SizeError)?)
            }
            MgmKeyKind::Aes256(k) => {
                aes::Aes256::new(k).decrypt_block(block.try_into().map_err(|_| Error::SizeError)?)
            }
        }
        Ok(())
    }

    /// Given a challenge from a card, decrypts it and return the value
    pub(crate) fn card_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>> {
        let mut output = challenge.to_owned();
        self.decrypt_block(output.as_mut_slice())?;
        Ok(output)
    }

    /// Checks the authentication matches the challenge and auth data
    pub(crate) fn check_challenge(&self, challenge: &[u8], auth_data: &[u8]) -> Result<()> {
        let mut response = challenge.to_owned();

        self.encrypt_block(response.as_mut_slice())?;

        use subtle::ConstantTimeEq;
        if response.ct_eq(auth_data).unwrap_u8() != 1 {
            return Err(Error::AuthenticationError);
        }

        Ok(())
    }
}

impl AsRef<[u8]> for MgmKey {
    fn as_ref(&self) -> &[u8] {
        match &self.0 {
            MgmKeyKind::Aes128(k) => k.as_ref(),
            MgmKeyKind::Aes192(k) => k.as_ref(),
            MgmKeyKind::Aes256(k) => k.as_ref(),
        }
    }
}

/// Manager for the YubiKey
/// Allows to enable applications hosted on the YubiKey
#[cfg(feature = "untested")]
pub struct Manager {
    client: YubiKey,
}

#[cfg(feature = "untested")]
impl Manager {
    /// Open the manager applet on the YubiKey
    pub fn new(client: YubiKey) -> Result<Self> {
        let mut manager = Self { client };
        manager.begin_transaction()?;
        Ok(manager)
    }

    /// Begin a transaction with the management applet selected.
    ///
    /// The applet is selected every time rather than once in [`Manager::new`]:
    /// the card is shared, so another program may have selected a different
    /// applet since the last call, and a configuration write must not be sent
    /// to whatever happens to be selected.
    fn begin_transaction(&mut self) -> Result<Transaction<'_>> {
        let txn = self.client.card.transaction()?;
        txn.select_application(
            APPLET_ID,
            APPLET_NAME,
            "failed selecting management application",
        )?;
        Ok(txn)
    }

    /// Read the configuration, apply `update` to it and write it back, all
    /// within one transaction so no other program can act on the card between
    /// the read and the write.
    fn update_config(
        &mut self,
        update: impl FnOnce(&mut DeviceConfig),
        current_lock: Option<Lock>,
        new_lock: Option<Lock>,
    ) -> Result<()> {
        let mut txn = self.begin_transaction()?;

        let mut info = txn.read_config()?;
        update(&mut info.config);
        txn.write_config(info.config, current_lock, new_lock)
    }

    /// Enable YubiHSM applet
    pub fn enable_yubihsm(&mut self) -> Result<()> {
        self.update_config(
            |config| config.usb_enabled_apps |= Capability::HSMAUTH,
            None,
            None,
        )
    }

    /// Enable PIV applet
    pub fn enable_piv(&mut self) -> Result<()> {
        self.update_config(
            |config| config.usb_enabled_apps |= Capability::PIV,
            None,
            None,
        )
    }

    /// Disable NFC interface on the device
    pub fn disable_nfc(&mut self) -> Result<()> {
        self.update_config(
            |config| config.nfc_enabled_apps = Some(Capability::empty()),
            None,
            None,
        )
    }

    /// Lock configuration of the device
    pub fn lock_config(
        &mut self,
        current_lock: Option<Lock>,
        new_lock: Option<Lock>,
    ) -> Result<()> {
        self.update_config(|_config| {}, current_lock, new_lock)
    }

    /// Read configuration from yubikey
    pub fn read_config(&mut self) -> Result<DeviceInfo> {
        self.begin_transaction()?.read_config()
    }

    /// Return the inner [`YubiKey`]
    pub fn into_inner(mut self) -> Result<YubiKey> {
        self.client.card.transaction()?.select_piv_application()?;
        Ok(self.client)
    }
}

/// secret to lock YubiKey's configuration
#[derive(ZeroizeOnDrop)]
pub struct Lock(pub [u8; 16]);

impl Lock {
    /// Clear the locking of configuration
    pub const UNLOCKED: Lock = Lock([0; 16]);
}

/// Configuration for a device
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceConfig {
    /// List of applets that are available on the USB interface
    pub usb_enabled_apps: Capability,
    /// List of applets that are available on the NFC interface.
    /// Field will be set to None if the device doesn't support NFC
    pub nfc_enabled_apps: Option<Capability>,
    /// When set, the smartcard will automatically eject after the given time.
    pub auto_eject_timeout: Option<u16>,
    /// The timeout when waiting for touch for challenge response.
    pub challenge_response_timeout: Option<u8>,
    /// Configuration flags
    pub device_flags: Option<DeviceFlags>,
}

impl DeviceConfig {
    #[cfg(feature = "untested")]
    pub(crate) fn as_tlv(
        &self,
        reboot: bool,
        current_lock: Option<Lock>,
        new_lock: Option<Lock>,
    ) -> Result<Buffer> {
        // `data` holds the config-lock secret(s) (`current_lock`/`new_lock`) once
        // written below; keep it in a zeroizing buffer so the plaintext isn't
        // stranded on the stack, and return the serialized copy as a `Buffer`.
        let mut data = Zeroizing::new([0u8; CB_BUF_MAX]);

        // One length byte, then the fields.
        let (len_byte, fields) = data.split_first_mut().ok_or(Error::SizeError)?;
        let mut writer = TlvWriter::new(fields);

        if reboot {
            writer.write(TAG_REBOOT, &[])?;
        }

        if let Some(lock) = current_lock {
            writer.write(TAG_UNLOCK, &lock.0)?;
        }

        writer.write(TAG_USB_ENABLED, &self.usb_enabled_apps.bits().to_be_bytes())?;

        if let Some(nfc_enabled_apps) = self.nfc_enabled_apps {
            writer.write(TAG_NFC_ENABLED, &nfc_enabled_apps.bits().to_be_bytes())?;
        }

        if let Some(auto_eject_timeout) = self.auto_eject_timeout {
            writer.write(TAG_AUTO_EJECT_TIMEOUT, &auto_eject_timeout.to_be_bytes())?;
        }

        if let Some(challenge_response_timeout) = self.challenge_response_timeout {
            writer.write(
                TAG_CHALRESP_TIMEOUT,
                &challenge_response_timeout.to_be_bytes(),
            )?;
        }

        if let Some(device_flags) = self.device_flags {
            writer.write(TAG_DEVICE_FLAGS, &device_flags.bits().to_be_bytes())?;
        }

        if let Some(lock) = new_lock {
            writer.write(TAG_CONFIG_LOCK, &lock.0)?;
        }

        // The length has to fit its one byte; it is not cut down to fit.
        let fields_len = writer.len();
        *len_byte = u8::try_from(fields_len).map_err(|_| Error::SizeError)?;

        let message = fields_len
            .checked_add(1)
            .and_then(|len| data.get(..len))
            .ok_or(Error::SizeError)?;

        Ok(Zeroizing::new(message.to_vec()))
    }

    /// Is the NFC interface active
    pub fn nfc_enabled(&self) -> bool {
        // It happens that the yubikey will disable the NFC interface entirely if every applet is
        // disabled.
        self.nfc_enabled_apps
            .map(|nfc| !nfc.is_empty())
            .unwrap_or(false)
    }
}

bitflags! {
    /// Represents a set of applications.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Capability: u16 {
        /// One Time Password
        const OTP =0x01;
        /// U2F
        const U2F = 0x02;
        /// FIDO2
        const FIDO2 = 0x200;
        /// OATH
        const OATH = 0x20;
        /// PIV
        const PIV = 0x10;
        /// OpenPGP
        const OPENPGP = 0x08;
        /// HSM Auth
        const HSMAUTH = 0x100;

        /// General CCID bit
        const GENERAL_CCID = 0x04;
    }
}

/// Device information
/// This represents the configuration and the status of the device
pub struct DeviceInfo {
    /// Configuration of the YubiKey
    pub config: DeviceConfig,
    /// Is the configuration locked with a password?
    pub is_locked: bool,
}

impl DeviceInfo {
    #[cfg(feature = "untested")]
    pub(crate) fn parse(input: &[u8]) -> Result<Self> {
        /// A value that must be exactly `N` bytes long.
        fn exact<const N: usize>(value: &[u8]) -> Result<[u8; N]> {
            value.try_into().map_err(|_| Error::ParseError)
        }

        fn capability(value: &[u8]) -> Result<Capability> {
            Ok(Capability::from_bits_retain(u16::from_be_bytes(exact(
                value,
            )?)))
        }

        // One length byte, then exactly that many bytes of TLV fields, of
        // which there must be at least one.
        let (&len, mut rest) = input.split_first().ok_or(Error::ParseError)?;

        if rest.is_empty() || rest.len() != usize::from(len) {
            return Err(Error::ParseError);
        }

        let mut usb_enabled_apps = None;
        let mut nfc_enabled_apps = None;
        let mut auto_eject_timeout = None;
        let mut challenge_response_timeout = None;
        let mut device_flags = None;
        let mut is_locked = false;

        while !rest.is_empty() {
            let (next, tlv) = Tlv::parse(rest).map_err(|_| Error::ParseError)?;
            rest = next;

            match tlv.tag {
                TAG_USB_ENABLED => usb_enabled_apps = Some(capability(tlv.value)?),
                TAG_NFC_ENABLED => nfc_enabled_apps = Some(capability(tlv.value)?),
                TAG_AUTO_EJECT_TIMEOUT => {
                    auto_eject_timeout = Some(u16::from_be_bytes(exact(tlv.value)?));
                }
                TAG_CHALRESP_TIMEOUT => {
                    challenge_response_timeout = Some(u8::from_be_bytes(exact(tlv.value)?));
                }
                TAG_DEVICE_FLAGS => device_flags = Some(DeviceFlags::parse(tlv.value)?),
                TAG_CONFIG_LOCK => is_locked = tlv.value == [0x01],

                // Not reported to the caller, but still required to be
                // well-formed: a reply with a damaged field is not trusted.
                TAG_USB_SUPPORTED | TAG_NFC_SUPPORTED => {
                    capability(tlv.value)?;
                }
                TAG_SERIAL => {
                    exact::<4>(tlv.value)?;
                }
                TAG_FORM_FACTOR => {
                    FormFactor::parse(tlv.value)?;
                }
                TAG_VERSION => {
                    Version::parse(tlv.value)?;
                }

                // New unsupported tags
                _ => (),
            }
        }

        let config = DeviceConfig {
            usb_enabled_apps: usb_enabled_apps.ok_or(Error::ParseError)?,
            nfc_enabled_apps,
            auto_eject_timeout,
            challenge_response_timeout,
            device_flags,
        };

        Ok(DeviceInfo { config, is_locked })
    }
}

/// FormFactor of the YubiKey
#[derive(Debug, Copy, Clone, PartialEq)]
#[repr(u8)]
pub enum FormFactor {
    /// YubiKey reported an unknown form factor
    Unknown = 0x00,
    /// Full size USB-A YubiKey
    UsbAKeychain = 0x01,
    /// Nano USB-A YubiKey
    UsbANano = 0x02,
    /// Full size USB-C YubiKey
    UsbCKeychain = 0x03,
    /// Nano USB-C YubiKey
    UsbCNano = 0x04,
    /// Lightning // USB-C YubiKey
    UsbCLightning = 0x05,
    /// USB-A YubiKey with a fingerprint reader
    UsbABio = 0x06,
    /// USB-C YubiKey with a fingerprint reader
    UsbCBio = 0x07,
    /// Unsupported form factor
    Unsupported(u8),
}

impl FormFactor {
    #[cfg(feature = "untested")]
    fn parse(input: &[u8]) -> Result<Self> {
        let &[v] = input else {
            return Err(Error::ParseError);
        };

        Ok(match v {
            0 => Self::Unknown,
            1 => Self::UsbAKeychain,
            2 => Self::UsbANano,
            3 => Self::UsbCKeychain,
            4 => Self::UsbCNano,
            5 => Self::UsbCLightning,
            6 => Self::UsbABio,
            7 => Self::UsbCBio,
            v => Self::Unsupported(v),
        })
    }
}

bitflags! {
    /// Represents configuration flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct DeviceFlags: u8{
        /// Remote wake-up
        const REMOTE_WAKEUP = 0x40;
        /// Eject
        const Eject = 0x80;
    }
}

impl DeviceFlags {
    #[cfg(feature = "untested")]
    fn parse(input: &[u8]) -> Result<Self> {
        match *input {
            [bits] => Ok(Self::from_bits_retain(bits)),
            _ => Err(Error::ParseError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MgmAlgorithmId, MgmKey};
    use crate::Error;

    /// Device information as the management applet returns it: a length
    /// byte, then TLV fields.
    #[cfg(feature = "untested")]
    const DEVICE_INFO: [u8; 26] = [
        0x19, // 25 bytes follow
        0x01, 0x02, 0x02, 0x3f, // USB supported
        0x03, 0x02, 0x02, 0x3f, // USB enabled
        0x02, 0x04, 0x00, 0xbc, 0x61, 0x4e, // serial 12345678
        0x04, 0x01, 0x03, // form factor: USB-C keychain
        0x05, 0x03, 0x05, 0x07, 0x02, // version 5.7.2
        0x0a, 0x01, 0x01, // configuration is locked
    ];

    #[cfg(feature = "untested")]
    #[test]
    fn device_config_is_serialized_with_a_length_prefix() {
        use super::{Capability, DeviceConfig, DeviceFlags, Lock};

        let config = DeviceConfig {
            usb_enabled_apps: Capability::from_bits_retain(0x023f),
            nfc_enabled_apps: None,
            auto_eject_timeout: None,
            challenge_response_timeout: None,
            device_flags: None,
        };

        // Reboot flag, then the USB applications.
        assert_eq!(
            config.as_tlv(true, None, None).map(|data| data.to_vec()),
            Ok(vec![0x06, 0x0c, 0x00, 0x03, 0x02, 0x02, 0x3f])
        );

        // Every optional field, with the current lock first and the new
        // lock last.
        let full = DeviceConfig {
            nfc_enabled_apps: Some(Capability::PIV),
            auto_eject_timeout: Some(0x0102),
            challenge_response_timeout: Some(0x0f),
            device_flags: Some(DeviceFlags::Eject),
            ..config
        };
        let data = full
            .as_tlv(false, Some(Lock([0xaa; 16])), Some(Lock([0xbb; 16])))
            .expect("fits");

        let mut expected = vec![0x0b, 0x10];
        expected.extend_from_slice(&[0xaa; 16]);
        expected.extend_from_slice(&[
            0x03, 0x02, 0x02, 0x3f, // USB enabled
            0x0e, 0x02, 0x00, 0x10, // NFC enabled
            0x06, 0x02, 0x01, 0x02, // auto-eject timeout
            0x07, 0x01, 0x0f, // challenge-response timeout
            0x08, 0x01, 0x80, // device flags
            0x0a, 0x10,
        ]);
        expected.extend_from_slice(&[0xbb; 16]);

        assert_eq!(usize::from(data[0]), expected.len());
        assert_eq!(&data[1..], &expected[..]);
    }

    #[cfg(feature = "untested")]
    #[test]
    fn device_info_is_parsed() {
        use super::{Capability, DeviceInfo};

        let info = DeviceInfo::parse(&DEVICE_INFO).expect("well-formed device info");

        assert_eq!(
            info.config.usb_enabled_apps,
            Capability::from_bits_retain(0x023f)
        );
        assert!(info.config.usb_enabled_apps.contains(Capability::PIV));
        assert_eq!(info.config.nfc_enabled_apps, None);
        assert_eq!(info.config.device_flags, None);
        assert!(info.is_locked);
    }

    #[cfg(feature = "untested")]
    #[test]
    fn damaged_device_info_is_refused() {
        use super::DeviceInfo;

        let refused = |raw: &[u8]| DeviceInfo::parse(raw).err() == Some(Error::ParseError);

        // Nothing at all, or a length that disagrees with the data.
        assert!(refused(&[]));
        assert!(refused(&[0x00]));
        assert!(refused(&DEVICE_INFO[..25]));
        let mut longer = DEVICE_INFO.to_vec();
        longer.push(0x00);
        assert!(refused(&longer));

        // A field of the wrong size: one-byte "USB enabled".
        assert!(refused(&[0x03, 0x03, 0x01, 0x3f]));
        // The required "USB enabled" field is missing.
        assert!(refused(&[0x03, 0x04, 0x01, 0x03]));
        // A damaged field that is not reported is still not accepted.
        assert!(refused(&[0x07, 0x03, 0x02, 0x02, 0x3f, 0x05, 0x01, 0x05]));
        // Garbage after the last field used to be ignored.
        assert!(refused(&[0x05, 0x03, 0x02, 0x02, 0x3f, 0xff]));
    }

    #[test]
    fn key_length_selects_the_aes_variant() {
        for (len, algorithm) in [
            (16, MgmAlgorithmId::Aes128),
            (24, MgmAlgorithmId::Aes192),
            (32, MgmAlgorithmId::Aes256),
        ] {
            let key = MgmKey::from_bytes(vec![0x42; len], None).expect("valid key length");
            assert_eq!(key.algorithm_id(), algorithm);
            assert_eq!(key.as_ref().len(), len);
            assert_eq!(usize::from(key.key_size()), len);
        }
    }

    #[test]
    fn other_key_lengths_are_refused() {
        for len in [0, 8, 15, 17, 23, 25, 31, 33] {
            assert_eq!(
                MgmKey::from_bytes(vec![0; len], None).err(),
                Some(Error::ParseError),
                "{len}-byte key"
            );
        }
    }

    #[test]
    fn explicit_algorithm_must_match_the_key_length() {
        assert_eq!(
            MgmKey::from_bytes([0u8; 16], Some(MgmAlgorithmId::Aes192)).err(),
            Some(Error::SizeError)
        );
        assert_eq!(
            MgmKey::from_bytes([0u8; 24], Some(MgmAlgorithmId::Aes256)).err(),
            Some(Error::SizeError)
        );
    }

    #[test]
    fn algorithm_ids_round_trip() {
        for algorithm in [
            MgmAlgorithmId::Aes128,
            MgmAlgorithmId::Aes192,
            MgmAlgorithmId::Aes256,
        ] {
            assert_eq!(MgmAlgorithmId::try_from(u8::from(algorithm)), Ok(algorithm));
        }
    }

    /// 3DES is known and refused; an identifier nobody has heard of is a
    /// different error.
    #[test]
    fn triple_des_is_recognized_and_refused() {
        assert_eq!(MgmAlgorithmId::try_from(0x03), Err(Error::NotSupported));
        assert_eq!(MgmAlgorithmId::try_from(0x99), Err(Error::AlgorithmError));
    }

    /// Known-answer test from FIPS-197 appendix C.2 (AES-192).
    #[test]
    fn challenge_response_matches_fips_197_vector() {
        let key_bytes: Vec<u8> = (0x00..=0x17).collect();
        let plaintext = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let ciphertext = [
            0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
            0x71, 0x91,
        ];

        let key = MgmKey::from_bytes(key_bytes, None).expect("24-byte key");
        assert_eq!(key.algorithm_id(), MgmAlgorithmId::Aes192);

        // The card sends its challenge encrypted; we decrypt it.
        assert_eq!(key.card_challenge(&ciphertext), Ok(plaintext.to_vec()));

        // The card proves it knows the key by encrypting our challenge.
        assert_eq!(key.check_challenge(&plaintext, &ciphertext), Ok(()));

        let mut wrong = ciphertext;
        wrong[0] ^= 0x01;
        assert_eq!(
            key.check_challenge(&plaintext, &wrong),
            Err(Error::AuthenticationError)
        );

        // An 8-byte (3DES-sized) block is not accepted.
        assert_eq!(
            key.check_challenge(&plaintext[..8], &ciphertext[..8]),
            Err(Error::SizeError)
        );
    }
}
