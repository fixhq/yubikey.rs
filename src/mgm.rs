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
        Buffer, Serial, Version,
        consts::{
            CB_BUF_MAX, TAG_AUTO_EJECT_TIMEOUT, TAG_CHALRESP_TIMEOUT, TAG_CONFIG_LOCK,
            TAG_DEVICE_FLAGS, TAG_FORM_FACTOR, TAG_NFC_ENABLED, TAG_NFC_SUPPORTED, TAG_REBOOT,
            TAG_SERIAL, TAG_UNLOCK, TAG_USB_ENABLED, TAG_USB_SUPPORTED, TAG_VERSION,
        },
        serialization::Tlv,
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
    pub fn get_default(_yubikey: &YubiKey) -> Result<Self> {
        Ok(Self(MgmKeyKind::Aes192(DEFAULT_MGM_KEY.into())))
    }

    /// Resets the management key for the given YubiKey to the default value for that
    /// Yubikey's firmware version.
    ///
    /// This will wipe any metadata related to derived and PIN-protected management keys.
    pub fn set_default(yubikey: &mut YubiKey) -> Result<()> {
        Self::get_default(yubikey)?.set_manual(yubikey, false)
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
            .inspect_err(|e| error!("could not set new derived mgm key, err = {}", e))?;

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
        let txn = Transaction::new(&mut self.client.card)?;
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
        Transaction::new(&mut self.client.card)?.select_piv_application()?;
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
        let mut len = data.len();
        let mut data_remaining = &mut data[1..];

        if reboot {
            let offset = Tlv::write(data_remaining, TAG_REBOOT, &[])?;
            data_remaining = &mut data_remaining[offset..];
        }

        if let Some(lock) = current_lock {
            let offset = Tlv::write(data_remaining, TAG_UNLOCK, &lock.0[..])?;
            data_remaining = &mut data_remaining[offset..];
        }

        {
            let offset = Tlv::write(
                data_remaining,
                TAG_USB_ENABLED,
                &self.usb_enabled_apps.bits().to_be_bytes()[..],
            )?;
            data_remaining = &mut data_remaining[offset..];
        }
        if let Some(nfc_enabled_apps) = self.nfc_enabled_apps {
            let offset = Tlv::write(
                data_remaining,
                TAG_NFC_ENABLED,
                &nfc_enabled_apps.bits().to_be_bytes()[..],
            )?;
            data_remaining = &mut data_remaining[offset..];
        }
        if let Some(auto_eject_timeout) = self.auto_eject_timeout {
            let offset = Tlv::write(
                data_remaining,
                TAG_AUTO_EJECT_TIMEOUT,
                &auto_eject_timeout.to_be_bytes()[..],
            )?;
            data_remaining = &mut data_remaining[offset..];
        }
        if let Some(challenge_response_timeout) = self.challenge_response_timeout {
            let offset = Tlv::write(
                data_remaining,
                TAG_CHALRESP_TIMEOUT,
                &challenge_response_timeout.to_be_bytes()[..],
            )?;
            data_remaining = &mut data_remaining[offset..];
        }
        if let Some(device_flags) = self.device_flags {
            let offset = Tlv::write(
                data_remaining,
                TAG_DEVICE_FLAGS,
                &device_flags.bits().to_be_bytes()[..],
            )?;
            data_remaining = &mut data_remaining[offset..];
        }

        if let Some(lock) = new_lock {
            let offset = Tlv::write(data_remaining, TAG_CONFIG_LOCK, &lock.0[..])?;
            data_remaining = &mut data_remaining[offset..];
        }

        len -= data_remaining.len();
        data[0] = (len - 1) as u8;
        Ok(Zeroizing::new(data[..len].to_vec()))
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
        use nom::{
            Parser,
            bytes::complete::take,
            combinator::{eof, map},
            multi::fold_many1,
            number::complete::{be_u16, be_u32, u8},
        };

        fn u8_parser(i: &[u8]) -> nom::IResult<&[u8], u8> {
            let (i, v) = u8(i)?;
            let (i, _) = eof(i)?;

            Ok((i, v))
        }
        fn u16_parser(i: &[u8]) -> nom::IResult<&[u8], u16> {
            let (i, v) = be_u16(i)?;
            let (i, _) = eof(i)?;

            Ok((i, v))
        }

        fn capability_parser(i: &[u8]) -> nom::IResult<&[u8], Capability> {
            let (i, v) = map(be_u16, Capability::from_bits_retain).parse(i)?;
            let (i, _) = eof(i)?;

            Ok((i, v))
        }
        fn serial_parser(i: &[u8]) -> nom::IResult<&[u8], Serial> {
            let (i, v) = map(be_u32, Serial).parse(i)?;
            let (i, _) = eof(i)?;

            Ok((i, v))
        }

        #[derive(Debug, Default)]
        struct Info {
            usb_supported_apps: Option<Capability>,
            usb_enabled_apps: Option<Capability>,
            nfc_supported_apps: Option<Capability>,
            nfc_enabled_apps: Option<Capability>,
            serial: Option<Serial>,
            form_factor: Option<FormFactor>,
            version: Option<Version>,
            auto_eject_timeout: Option<u16>,
            challenge_response_timeout: Option<u8>,
            device_flags: Option<DeviceFlags>,
            is_locked: bool,
        }

        let (input, len) = u8(input).map_err(|_: nom::Err<()>| Error::ParseError)?;
        let (input, rest) = take(len)(input).map_err(|_: nom::Err<()>| Error::ParseError)?;
        let (_, _) = eof(input).map_err(|_: nom::Err<()>| Error::ParseError)?;

        let out = fold_many1(
            |input| Tlv::parse(input).map_err(|_| nom::Err::Error(())),
            || Ok(Info::default()),
            |acc: Result<Info>, tlv| match acc {
                Ok(mut config) => {
                    match tlv.tag {
                        v if v == TAG_USB_SUPPORTED => {
                            config.usb_supported_apps = Some(
                                capability_parser(tlv.value)
                                    .map_err(|_| Error::ParseError)?
                                    .1,
                            );
                            Ok(config)
                        }
                        v if v == TAG_USB_ENABLED => {
                            config.usb_enabled_apps = Some(
                                capability_parser(tlv.value)
                                    .map_err(|_| Error::ParseError)?
                                    .1,
                            );
                            Ok(config)
                        }
                        v if v == TAG_NFC_SUPPORTED => {
                            config.nfc_supported_apps = Some(
                                capability_parser(tlv.value)
                                    .map_err(|_| Error::ParseError)?
                                    .1,
                            );
                            Ok(config)
                        }
                        v if v == TAG_NFC_ENABLED => {
                            config.nfc_enabled_apps = Some(
                                capability_parser(tlv.value)
                                    .map_err(|_| Error::ParseError)?
                                    .1,
                            );
                            Ok(config)
                        }
                        v if v == TAG_SERIAL => {
                            config.serial =
                                Some(serial_parser(tlv.value).map_err(|_| Error::ParseError)?.1);
                            Ok(config)
                        }
                        v if v == TAG_FORM_FACTOR => {
                            config.form_factor = Some(FormFactor::parse(tlv.value)?);
                            Ok(config)
                        }
                        v if v == TAG_VERSION => {
                            config.version = Some(Version::parse(tlv.value)?);
                            Ok(config)
                        }
                        v if v == TAG_AUTO_EJECT_TIMEOUT => {
                            config.auto_eject_timeout =
                                Some(u16_parser(tlv.value).map_err(|_| Error::ParseError)?.1);
                            Ok(config)
                        }
                        v if v == TAG_CHALRESP_TIMEOUT => {
                            config.challenge_response_timeout =
                                Some(u8_parser(tlv.value).map_err(|_| Error::ParseError)?.1);
                            Ok(config)
                        }
                        v if v == TAG_DEVICE_FLAGS => {
                            config.device_flags = Some(
                                DeviceFlags::parse(tlv.value)
                                    .map_err(|_| Error::ParseError)?
                                    .1,
                            );
                            Ok(config)
                        }
                        v if v == TAG_CONFIG_LOCK => {
                            config.is_locked = tlv.value == b"\x01";
                            Ok(config)
                        }
                        // TODO(baloo): implement config lock
                        _unsupported => {
                            // New unsupported tags
                            Ok(config)
                        }
                    }
                }
                err => err,
            },
        )
        .parse(rest)
        .map_err(|_: nom::Err<()>| Error::ParseError)?
        .1?;

        let Some(usb_enabled_apps) = out.usb_enabled_apps else {
            return Err(Error::ParseError);
        };

        let config = DeviceConfig {
            usb_enabled_apps,
            nfc_enabled_apps: out.nfc_enabled_apps,
            auto_eject_timeout: out.auto_eject_timeout,
            challenge_response_timeout: out.challenge_response_timeout,
            device_flags: out.device_flags,
        };

        Ok(DeviceInfo {
            config,
            is_locked: out.is_locked,
        })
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
        use nom::{combinator::eof, number::complete::u8};

        let (i, v) = u8(input).map_err(|_: nom::Err<()>| Error::ParseError)?;
        let (_i, _) = eof(i).map_err(|_: nom::Err<()>| Error::ParseError)?;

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
    fn parse(i: &[u8]) -> nom::IResult<&[u8], Self> {
        use nom::{
            Parser,
            combinator::{eof, map},
            number::complete::u8,
        };

        let (i, v) = map(u8, Self::from_bits_retain).parse(i)?;
        let (i, _) = eof(i)?;

        Ok((i, v))
    }
}

#[cfg(test)]
mod tests {
    use super::{MgmAlgorithmId, MgmKey};
    use crate::Error;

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
