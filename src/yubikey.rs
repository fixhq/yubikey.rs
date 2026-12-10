//! YubiKey-related types and communication support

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
    apdu::{Apdu, Ins},
    cccid::CccId,
    chuid::ChuId,
    config::Config,
    error::{Error, Result},
    mgm::MgmKey,
    piv,
    reader::{Context, Reader},
    serialization::Tlv,
    transaction::{Connection, Transaction, check_pin_length},
};
use cipher::common::getrandom::SysRng;
use log::{error, info};
use rand_core::TryRng;
use std::{
    fmt::{self, Display},
    str::FromStr,
};

#[cfg(feature = "untested")]
use {
    crate::{
        Buffer, ObjectId,
        apdu::StatusWords,
        consts::{TAG_ADMIN_FLAGS_1, TAG_ADMIN_TIMESTAMP},
        metadata::AdminData,
        mgm::{self, MgmAlgorithmId},
        transaction::ChangeRefAction,
    },
    std::time::{SystemTime, UNIX_EPOCH},
};

/// Flag for PUK blocked
pub(crate) const ADMIN_FLAGS_1_PUK_BLOCKED: u8 = 0x01;

/// Card management key
pub(crate) const KEY_CARDMGM: u8 = 0x9b;

const TAG_DYN_AUTH: u8 = 0x7c;

/// Fields inside the dynamic authentication template.
const TAG_AUTH_WITNESS: u8 = 0x80;
const TAG_AUTH_CHALLENGE: u8 = 0x81;
const TAG_AUTH_RESPONSE: u8 = 0x82;

/// Largest cipher block a management key algorithm uses (AES: 16 bytes).
const MAX_AUTH_BLOCK: usize = 16;

/// Extracts the one field a card's authentication reply must consist of: a
/// dynamic authentication template (`7c`) holding exactly the field `tag`.
///
/// Anything else (another tag, more fields, bytes left over, a length that
/// does not match the data) is [`Error::AuthenticationError`]. The reply is
/// taken apart with the TLV parser rather than read at fixed offsets, so a
/// reply of an unexpected shape is refused instead of being misread.
fn dynamic_auth_field(reply: &[u8], tag: u8) -> Result<&[u8]> {
    let (rest, template) = Tlv::parse(reply).map_err(|_| Error::AuthenticationError)?;

    if !rest.is_empty() || template.tag != TAG_DYN_AUTH {
        return Err(Error::AuthenticationError);
    }

    let (rest, field) = Tlv::parse(template.value).map_err(|_| Error::AuthenticationError)?;

    if !rest.is_empty() || field.tag != tag {
        return Err(Error::AuthenticationError);
    }

    Ok(field.value)
}

/// YubiKey serial number.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct Serial(pub u32);

impl From<u32> for Serial {
    fn from(num: u32) -> Serial {
        Serial(num)
    }
}

impl From<Serial> for u32 {
    fn from(serial: Serial) -> u32 {
        serial.0
    }
}

impl TryFrom<&[u8]> for Serial {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 4 {
            return Err(Error::SizeError);
        }

        let mut arr = [0u8; 4];
        arr[(4 - bytes.len())..].copy_from_slice(bytes);
        Ok(Self(u32::from_be_bytes(arr)))
    }
}

impl FromStr for Serial {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        s.parse().map(Serial).map_err(|_| Error::ParseError)
    }
}

impl Display for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// YubiKey version.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Version {
    /// Major version component
    pub major: u8,

    /// Minor version component
    pub minor: u8,

    /// Patch version component
    pub patch: u8,
}

impl Version {
    /// Oldest firmware this library works with.
    ///
    /// 5.7 is the first firmware with AES-192 as the default management key
    /// and the first with RSA 3072/4096, Ed25519 and X25519. Older firmware
    /// relies on 3DES and has no fix for the ECDSA side channel in Yubico
    /// advisory YSA-2024-03.
    pub const MIN_SUPPORTED: Version = Version {
        major: 5,
        minor: 7,
        patch: 0,
    };

    /// Is this firmware version supported by this library?
    ///
    /// Supported means [`Version::MIN_SUPPORTED`] or newer within the same
    /// major version. A newer major version is refused until support for it
    /// has been added, rather than assumed to behave the same.
    pub fn is_supported(self) -> bool {
        self.major == Self::MIN_SUPPORTED.major && self >= Self::MIN_SUPPORTED
    }

    /// Parse a version from bytes
    pub fn new(bytes: [u8; 3]) -> Version {
        Version {
            major: bytes[0],
            minor: bytes[1],
            patch: bytes[2],
        }
    }

    #[cfg(feature = "untested")]
    pub(crate) fn parse(input: &[u8]) -> Result<Self> {
        match *input {
            [major, minor, patch] => Ok(Self {
                major,
                minor,
                patch,
            }),
            _ => Err(Error::ParseError),
        }
    }
}

impl Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Encodes `time` the way the "PIN last changed" admin item stores it: seconds
/// since the Unix epoch as four little-endian bytes.
///
/// Four bytes is the size `Config` reads back and the size yubico-piv-tool
/// writes. A time before 1970 or after the year 2106 does not fit and is an
/// error rather than a wrapped value.
#[cfg(feature = "untested")]
fn pin_timestamp(time: SystemTime) -> Result<[u8; 4]> {
    let seconds = time.duration_since(UNIX_EPOCH)?.as_secs();

    u32::try_from(seconds)
        .map(u32::to_le_bytes)
        .map_err(|_| Error::RangeError)
}

/// Checks the attempt counts for [`YubiKey::set_pin_retries`].
///
/// Zero attempts would leave a PIN or PUK that is blocked from the start.
#[cfg(feature = "untested")]
fn check_retry_counts(pin_tries: u8, puk_tries: u8) -> Result<()> {
    if pin_tries == 0 || puk_tries == 0 {
        return Err(Error::RangeError);
    }

    Ok(())
}

/// Picks the single usable device out of the results of opening every reader.
///
/// `release` is called for every opened device that is not returned.
fn select_only<T>(
    candidates: impl IntoIterator<Item = Result<T>>,
    release: impl Fn(T),
) -> Result<T> {
    let mut found: Option<T> = None;
    let mut unsupported = None;

    for candidate in candidates {
        match candidate {
            Ok(device) => {
                if let Some(previous) = found.take() {
                    // Two usable devices: refuse to guess.
                    release(previous);
                    release(device);
                    return Err(Error::MultipleYubiKeys);
                }

                found = Some(device);
            }
            // A reader we could not look into may hold another YubiKey, so
            // "the only one we could open" is not "the only one".
            Err(
                e @ Error::PcscError {
                    inner: Some(pcsc::Error::SharingViolation),
                },
            ) => {
                if let Some(previous) = found.take() {
                    release(previous);
                }
                return Err(e);
            }
            // Remember this so the caller is told why the key was refused
            // instead of "not found".
            Err(e @ Error::UnsupportedFirmware { .. }) => {
                unsupported.get_or_insert(e);
            }
            // An empty reader, or a card that is not a YubiKey.
            Err(_) => (),
        }
    }

    found.ok_or(unsupported.unwrap_or(Error::NotFound))
}

/// YubiKey device: primary API for opening a session and performing various operations.
///
/// Almost all functionality in this library will require an open session
/// with a YubiKey which is represented by this type.
///
/// The PIN is never stored: [`YubiKey::verify_pin`] sends it to the device and
/// keeps no copy, so nothing here holds it after the call returns.
// TODO(tarcieri): reduce coupling to internal fields via `pub(crate)`
pub struct YubiKey {
    pub(crate) card: Connection,
    pub(crate) name: String,
    pub(crate) version: Version,
    pub(crate) serial: Serial,
}

impl fmt::Debug for YubiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YubiKey")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("serial", &self.serial)
            .finish_non_exhaustive()
    }
}

impl YubiKey {
    /// Open a connection to the one YubiKey attached to this system.
    ///
    /// This succeeds only when it is certain which YubiKey is meant:
    ///
    /// - If more than one YubiKey can be opened, the error is
    ///   [`Error::MultipleYubiKeys`].
    /// - If any reader is in use by another program and cannot be shared, the
    ///   error is that PC/SC sharing violation. The busy reader may hold a
    ///   second YubiKey, so returning the one that happened to be free could
    ///   hand back the wrong device.
    /// - If no YubiKey is found, the error is [`Error::NotFound`], or
    ///   [`Error::UnsupportedFirmware`] if one was found with firmware older
    ///   than [`Version::MIN_SUPPORTED`].
    ///
    /// When more than one YubiKey or smart card reader is in play, use
    /// [`YubiKey::open_by_serial`] or [`yubikey::reader::Context`][`Context`]
    /// to say which one you want.
    pub fn open() -> Result<Self> {
        let mut readers = Context::open()?;

        select_only(readers.iter()?.map(|reader| reader.open()), |yubikey| {
            // Not the device we will use: release it without resetting it.
            let _ = yubikey.disconnect(pcsc::Disposition::LeaveCard);
        })
        .inspect_err(|e| error!("could not select a single YubiKey: {}", e))
    }

    /// Open a YubiKey with a specific serial number.
    pub fn open_by_serial(serial: Serial) -> Result<Self> {
        let mut readers = Context::open()?;

        let mut open_error = None;

        for reader in readers.iter()? {
            let yubikey = match reader.open() {
                Ok(yk) => yk,
                Err(e) => {
                    // Save the first error we see that indicates we might have been able
                    // to find a matching YubiKey: a reader that was busy, or a
                    // YubiKey whose firmware is refused before its serial is read.
                    if open_error.is_none()
                        && matches!(
                            e,
                            Error::PcscError {
                                inner: Some(pcsc::Error::SharingViolation),
                            } | Error::UnsupportedFirmware { .. }
                        )
                    {
                        open_error = Some(e);
                    }
                    continue;
                }
            };

            if serial == yubikey.serial() {
                return Ok(yubikey);
            } else {
                // We didn't want this YubiKey; don't reset it.
                let _ = yubikey.disconnect(pcsc::Disposition::LeaveCard);
            }
        }

        Err(if let Some(e) = open_error {
            e
        } else {
            error!("no YubiKey detected with serial: {}", serial);
            Error::NotFound
        })
    }

    /// Reconnect to a YubiKey.
    ///
    /// The card is reset, which clears PIN verification and management key
    /// authentication. The PIN is not kept by this type, so call
    /// [`YubiKey::verify_pin`] (and [`YubiKey::authenticate`] if needed) again
    /// afterwards.
    #[cfg(feature = "untested")]
    pub fn reconnect(&mut self) -> Result<()> {
        info!("trying to reconnect to current reader");

        self.card.reconnect()?;

        let txn = self.card.transaction()?;
        txn.select_piv_application()
    }

    /// Disconnect from the YubiKey.
    ///
    /// In case of error, ownership of the YubiKey is returned to the caller.
    ///
    /// # Note
    ///
    /// `YubiKey` implements `Drop` which automatically disconnects the card using
    /// `Disposition::ResetCard`; you only need to call this function if you want to
    /// handle errors or use a different disposition method.
    ///
    /// The reset on drop is what clears PIN verification and management key
    /// authentication, so that no other program sharing the card can ride on
    /// them. It also clears the state other programs have built up with the
    /// card. [`Disposition::LeaveCard`](crate::Disposition::LeaveCard) avoids
    /// disturbing them, and is the right choice **only** for a session that
    /// never verified the PIN or authenticated the management key, such as
    /// one that just read public information.
    pub fn disconnect(
        self,
        disposition: pcsc::Disposition,
    ) -> core::result::Result<(), (Self, Error)> {
        let Self {
            card,
            name,
            version,
            serial,
        } = self;

        card.disconnect(disposition).map_err(|(card, e)| {
            (
                Self {
                    card,
                    name,
                    version,
                    serial,
                },
                e,
            )
        })
    }

    /// Begin a transaction, making sure the PIV application is selected.
    ///
    /// See [`Transaction::ensure_piv_selected`] for why the selection is
    /// checked every time.
    pub(crate) fn begin_transaction(&mut self) -> Result<Transaction<'_>> {
        // TODO(tarcieri): reconnect support
        let txn = self.card.transaction()?;
        txn.ensure_piv_selected()?;
        Ok(txn)
    }

    /// Begin a transaction without checking which application is selected.
    ///
    /// Only for commands that must directly follow an earlier one, where the
    /// extra status command sent by [`YubiKey::begin_transaction`] would break
    /// the sequence: a signature or decryption with a PIN-always key must come
    /// immediately after the PIN is verified, and the response to an
    /// authentication challenge must come immediately after the challenge.
    pub(crate) fn begin_transaction_without_reselect(&mut self) -> Result<Transaction<'_>> {
        self.card.transaction()
    }

    /// A `YubiKey` on firmware 5.7.2 that talks to a scripted card.
    #[cfg(test)]
    pub(crate) fn replaying(replay: &crate::transaction::replay::Replay) -> Self {
        Self {
            card: Connection::Replay(replay.clone()),
            name: String::from("scripted card"),
            version: Version {
                major: 5,
                minor: 7,
                patch: 2,
            },
            serial: Serial(12_345_678),
        }
    }

    /// Get the name of the associated PC/SC card reader.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Get the YubiKey's PIV application version.
    ///
    /// This always uses the cached version queried when the key is initialized.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Get YubiKey device serial number.
    ///
    /// This always uses the cached version queried when the key is initialized.
    pub fn serial(&self) -> Serial {
        self.serial
    }

    /// Get device configuration.
    pub fn config(&mut self) -> Result<Config> {
        Config::get(self)
    }

    /// Get Cardholder Unique Identifier (CHUID).
    pub fn chuid(&mut self) -> Result<ChuId> {
        ChuId::get(self)
    }

    /// Get Cardholder Capability Container (CCC) Identifier.
    pub fn cccid(&mut self) -> Result<CccId> {
        CccId::get(self)
    }

    /// Authenticate to the card using the provided management key (MGM).
    pub fn authenticate(&mut self, mgm_key: &MgmKey) -> Result<()> {
        let txn = self.begin_transaction()?;

        // Ask the card for a "witness": a random value encrypted with its
        // management key.
        let card_response = Apdu::new(Ins::Authenticate)
            .params(mgm_key.algorithm_id().into(), KEY_CARDMGM)
            .data([TAG_DYN_AUTH, 0x02, TAG_AUTH_WITNESS, 0x00])?
            .transmit(&txn, 261)?;

        if !card_response.is_success() {
            return Err(Error::AuthenticationError);
        }

        // Decrypting it proves to the card that we hold the key. A witness
        // that is not exactly one cipher block is not accepted.
        let witness = dynamic_auth_field(card_response.data(), TAG_AUTH_WITNESS)?;
        let decrypted_witness = mgm_key
            .card_challenge(witness)
            .map_err(|_| Error::AuthenticationError)?;

        // Send it back together with a challenge of our own.
        let mut host_challenge = vec![0u8; decrypted_witness.len()];
        SysRng
            .try_fill_bytes(&mut host_challenge)
            .map_err(|_| Error::GenericError)?;

        let mut fields = [0u8; 2 * (2 + MAX_AUTH_BLOCK)];
        let mut fields_len = Tlv::write(&mut fields, TAG_AUTH_WITNESS, &decrypted_witness)?;
        fields_len += Tlv::write(
            &mut fields[fields_len..],
            TAG_AUTH_CHALLENGE,
            &host_challenge,
        )?;

        let mut data = [0u8; 2 + 2 * (2 + MAX_AUTH_BLOCK)];
        let data_len = Tlv::write(&mut data, TAG_DYN_AUTH, &fields[..fields_len])?;

        let authentication = Apdu::new(Ins::Authenticate)
            .params(mgm_key.algorithm_id().into(), KEY_CARDMGM)
            .data(&data[..data_len])?
            .transmit(&txn, 261)?;

        if !authentication.is_success() {
            return Err(Error::AuthenticationError);
        }

        // The card proves it holds the key by returning our challenge
        // encrypted. The comparison is constant time.
        let response = dynamic_auth_field(authentication.data(), TAG_AUTH_RESPONSE)?;
        mgm_key.check_challenge(&host_challenge, response)
    }

    /// Get the PIV keys contained in this YubiKey.
    pub fn piv_keys(&mut self) -> Result<Vec<piv::Key>> {
        piv::Key::list(self)
    }

    /// Deauthenticate.
    #[cfg(feature = "untested")]
    pub fn deauthenticate(&mut self) -> Result<()> {
        let txn = self.begin_transaction()?;

        let status_words = Apdu::new(Ins::SelectApplication)
            .p1(0x04)
            .data(mgm::APPLET_ID)?
            .transmit(&txn, 255)?
            .status_words();

        if !status_words.is_success() {
            error!(
                "Failed selecting mgmt application: {:04x}",
                status_words.code()
            );
            return Err(match status_words {
                StatusWords::NotFoundError => Error::AppletNotFound {
                    applet_name: mgm::APPLET_NAME,
                },
                _ => Error::GenericError,
            });
        }

        // Selecting another application is what drops the authentication; go
        // back to PIV so the card is not left on the management application.
        txn.select_piv_application()
    }

    /// Verify device PIN.
    ///
    /// The PIN must be 6 to 8 bytes. Any other length, including an empty PIN,
    /// is refused with [`Error::SizeError`] before anything is sent, so it
    /// cannot use up an attempt. To read the remaining attempts, call
    /// [`YubiKey::get_pin_retries`].
    ///
    /// The PIN is sent to the device and not retained.
    pub fn verify_pin(&mut self, pin: &[u8]) -> Result<()> {
        // Checked before the transaction starts, so that truly nothing is
        // sent for a PIN that cannot be valid.
        check_pin_length(pin)?;

        let txn = self.begin_transaction()?;
        txn.verify_pin(pin)
    }

    /// Get the number of PIN attempts remaining before the PIN is blocked.
    ///
    /// The count is read from the PIN's metadata, so the session is left as it
    /// was: PIN verification and management key authentication are kept, and
    /// no PIN attempt is used.
    pub fn get_pin_retries(&mut self) -> Result<u8> {
        let txn = self.begin_transaction()?;

        txn.get_metadata(piv::SlotId::Management(piv::ManagementSlotId::Pin))?
            .remaining_retries()
    }

    /// Set how many attempts the PIN and the PUK allow before they block.
    ///
    /// # This resets the PIN and the PUK
    ///
    /// The device sets both back to their factory defaults (`123456` and
    /// `12345678`) as part of this command. Set new values with
    /// [`YubiKey::change_pin`] and [`YubiKey::change_puk`] straight afterwards.
    ///
    /// Both counts must be at least 1; zero is refused with
    /// [`Error::RangeError`] and nothing is sent. The management key must be
    /// authenticated and the PIN verified first.
    #[cfg(feature = "untested")]
    pub fn set_pin_retries(&mut self, pin_tries: u8, puk_tries: u8) -> Result<()> {
        check_retry_counts(pin_tries, puk_tries)?;

        let txn = self.begin_transaction()?;

        let templ = [0, Ins::SetPinRetries.code(), pin_tries, puk_tries];

        let status_words = txn.transfer_data(&templ, &[], 255)?.status_words();

        match status_words {
            StatusWords::Success => Ok(()),
            StatusWords::AuthBlockedError => Err(Error::AuthenticationError),
            StatusWords::SecurityStatusError => Err(Error::AuthenticationError),
            _ => Err(Error::GenericError),
        }
    }

    /// Change the Personal Identification Number (PIN).
    ///
    /// The default PIN code is `123456`.
    #[cfg(feature = "untested")]
    pub fn change_pin(&mut self, current_pin: &[u8], new_pin: &[u8]) -> Result<()> {
        let txn = self.begin_transaction()?;
        txn.change_ref(ChangeRefAction::ChangePin, current_pin, new_pin)
    }

    /// Record the current time as the moment the PIN was last changed.
    ///
    /// The time is stored in the device's admin data and reported by
    /// [`YubiKey::config`] as `pin_last_changed`. Writing admin data requires
    /// the management key to be authenticated, which is why
    /// [`YubiKey::change_pin`] does not do this by itself.
    #[cfg(feature = "untested")]
    pub fn set_pin_last_changed(&mut self) -> Result<()> {
        let txn = self.begin_transaction()?;

        // A device with no admin data yet gets it created here.
        let mut admin_data = AdminData::read_or_empty(&txn)?;

        let tnow = pin_timestamp(SystemTime::now())?;

        admin_data
            .set_item(TAG_ADMIN_TIMESTAMP, &tnow)
            .inspect_err(|e| error!("could not set pin timestamp, err = {}", e))?;

        admin_data
            .write(&txn)
            .inspect_err(|e| error!("could not write admin data, err = {}", e))?;

        Ok(())
    }

    /// Change the PIN Unblocking Key (PUK). PUKs are codes for resetting
    /// lost/forgotten PINs, or devices that have become blocked because of too
    /// many failed attempts.
    ///
    /// The PUK is part of the PIV standard that the YubiKey follows.
    ///
    /// The default PUK code is `12345678`.
    #[cfg(feature = "untested")]
    pub fn change_puk(&mut self, current_puk: &[u8], new_puk: &[u8]) -> Result<()> {
        let txn = self.begin_transaction()?;
        txn.change_ref(ChangeRefAction::ChangePuk, current_puk, new_puk)
    }

    /// Block PUK: permanently prevent the PIN from becoming unblocked.
    #[cfg(feature = "untested")]
    pub fn block_puk(&mut self) -> Result<()> {
        // The PUK attempt counter can be configured as high as 255, so this
        // many wrong attempts always blocks it. The bound also stops a card
        // that never reports "blocked" from holding this loop forever.
        const MAX_ATTEMPTS: usize = 256;

        let mut puk = [0x30, 0x42, 0x41, 0x44, 0x46, 0x30, 0x30, 0x44];
        let mut flags = [0];
        let mut blocked = false;

        let txn = self.begin_transaction()?;

        for _ in 0..MAX_ATTEMPTS {
            // Present a wrong PUK by asking to change it.
            match txn.change_ref(ChangeRefAction::ChangePuk, &puk, &puk) {
                // The guess was the real PUK, so nothing was used up. Guess
                // something else.
                Ok(()) => puk[0] = puk[0].wrapping_add(1),
                // Depending on the firmware, a blocked PUK is reported as
                // zero attempts left or as "locked".
                Err(Error::WrongPin { tries: 0 }) | Err(Error::PinLocked) => {
                    blocked = true;
                    break;
                }
                Err(Error::WrongPin { .. }) => (),
                Err(e) => return Err(e),
            }
        }

        if !blocked {
            error!(
                "the PUK did not block after {} wrong attempts",
                MAX_ATTEMPTS
            );
            return Err(Error::GenericError);
        }

        // Attempt to set the "PUK blocked" flag in admin data. This is best
        // effort. Admin data that cannot be read is left alone: treating a
        // read failure as "empty" and writing it back would erase the other
        // admin items.
        let mut admin_data = match AdminData::read_or_empty(&txn) {
            Ok(admin_data) => admin_data,
            Err(e) => {
                error!(
                    "could not read admin metadata, PUK blocked flag not set, err = {}",
                    e
                );
                return Ok(());
            }
        };

        if let Ok(item) = admin_data.get_item(TAG_ADMIN_FLAGS_1) {
            if item.len() == flags.len() {
                flags.copy_from_slice(item)
            } else {
                error!(
                    "admin flags exist, but are incorrect size: {} (expected {})",
                    item.len(),
                    flags.len()
                );
            }
        }

        flags[0] |= ADMIN_FLAGS_1_PUK_BLOCKED;

        if admin_data.set_item(TAG_ADMIN_FLAGS_1, &flags).is_ok() {
            if admin_data.write(&txn).is_err() {
                error!("could not write admin metadata");
            }
        } else {
            error!("could not set admin flags");
        }

        Ok(())
    }

    /// Unblock a Personal Identification Number (PIN) using a previously
    /// configured PIN Unblocking Key (PUK).
    #[cfg(feature = "untested")]
    pub fn unblock_pin(&mut self, puk: &[u8], new_pin: &[u8]) -> Result<()> {
        let txn = self.begin_transaction()?;
        txn.change_ref(ChangeRefAction::UnblockPin, puk, new_pin)
    }

    /// Fetch an object from the YubiKey.
    #[cfg(feature = "untested")]
    pub fn fetch_object(&mut self, object_id: ObjectId) -> Result<Buffer> {
        let txn = self.begin_transaction()?;
        txn.fetch_object(object_id)
    }

    /// Save an object.
    #[cfg(feature = "untested")]
    pub fn save_object(&mut self, object_id: ObjectId, indata: &mut [u8]) -> Result<()> {
        let txn = self.begin_transaction()?;
        txn.save_object(object_id, indata)
    }

    /// Get a challenge for authenticating with the management key.
    ///
    /// For callers that hold the management key somewhere this library cannot
    /// reach (an HSM, another process): encrypt the returned block with the
    /// key and pass the result to [`YubiKey::verify_auth_response`]. Every AES
    /// key size uses a 16-byte block. `algorithm` must be the algorithm of the
    /// device's management key.
    #[cfg(feature = "untested")]
    pub fn get_auth_challenge(&mut self, algorithm: MgmAlgorithmId) -> Result<[u8; 16]> {
        let txn = self.begin_transaction()?;

        let response = Apdu::new(Ins::Authenticate)
            .params(algorithm.into(), KEY_CARDMGM)
            .data([TAG_DYN_AUTH, 0x02, TAG_AUTH_CHALLENGE, 0x00])?
            .transmit(&txn, 261)?;

        if !response.is_success() {
            return Err(Error::AuthenticationError);
        }

        dynamic_auth_field(response.data(), TAG_AUTH_CHALLENGE)?
            .try_into()
            .map_err(|_| Error::AuthenticationError)
    }

    /// Verify the response to a challenge from [`YubiKey::get_auth_challenge`].
    ///
    /// This must be the next call after `get_auth_challenge`, with the same
    /// `algorithm`.
    #[cfg(feature = "untested")]
    pub fn verify_auth_response(
        &mut self,
        algorithm: MgmAlgorithmId,
        response: [u8; 16],
    ) -> Result<()> {
        let mut data = [0u8; 20];
        data[0] = TAG_DYN_AUTH;
        data[1] = 0x12;
        data[2] = 0x82;
        data[3] = 0x10;
        data[4..].copy_from_slice(&response);

        // Must directly follow `get_auth_challenge`.
        let txn = self.begin_transaction_without_reselect()?;

        let status_words = Apdu::new(Ins::Authenticate)
            .params(algorithm.into(), KEY_CARDMGM)
            .data(data)?
            .transmit(&txn, 261)?
            .status_words();

        if !status_words.is_success() {
            return Err(Error::AuthenticationError);
        }

        Ok(())
    }

    /// Reset YubiKey.
    ///
    /// WARNING: this is a destructive operation which will destroy all keys!
    ///
    /// The reset function is only available when both pins are blocked.
    #[cfg(feature = "untested")]
    pub fn reset_device(&mut self) -> Result<()> {
        let templ = [0, Ins::Reset.code(), 0, 0];
        let txn = self.begin_transaction()?;
        let status_words = txn.transfer_data(&templ, &[], 255)?.status_words();

        if !status_words.is_success() {
            return Err(Error::GenericError);
        }

        Ok(())
    }
}

impl<'a> TryFrom<&'a Reader<'_>> for YubiKey {
    type Error = Error;

    fn try_from(reader: &'a Reader<'_>) -> Result<Self> {
        let mut card =
            Connection::from(reader.connect().inspect_err(|e| {
                error!("error connecting to reader '{}': {}", reader.name(), e)
            })?);

        info!("connected to reader: {}", reader.name());

        let mut app_version_serial = || -> Result<(Version, Serial)> {
            let txn = card.transaction()?;
            txn.select_piv_application()?;

            let v = txn.get_version()?;

            // Fail closed before sending anything else to firmware this
            // library has no code for.
            if !v.is_supported() {
                return Err(Error::UnsupportedFirmware { version: v });
            }

            let s = txn.get_serial()?;
            Ok((v, s))
        };

        match app_version_serial() {
            Err(e) => {
                error!("Could not use reader: {}", e);

                // We were unable to use the card, so we've effectively only connected as
                // a side-effect of determining this. Avoid disrupting its internal state
                // any further (e.g. preserve the PIN cache of whatever applet is selected
                // currently).
                if let Err((_, e)) = card.disconnect(pcsc::Disposition::LeaveCard) {
                    error!("Failed to disconnect gracefully from card: {}", e);
                }

                Err(e)
            }
            Ok((version, serial)) => {
                let yubikey = YubiKey {
                    card,
                    name: String::from(reader.name()),
                    version,
                    serial,
                };

                Ok(yubikey)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Version, select_only};
    use crate::{Error, Result};
    use std::cell::RefCell;

    const BUSY: Error = Error::PcscError {
        inner: Some(pcsc::Error::SharingViolation),
    };
    const OLD_FIRMWARE: Error = Error::UnsupportedFirmware {
        version: Version {
            major: 5,
            minor: 4,
            patch: 3,
        },
    };

    /// Runs `select_only` over `candidates` and reports the result together
    /// with the devices that were released.
    fn select(candidates: Vec<Result<u32>>) -> (Result<u32>, Vec<u32>) {
        let released = RefCell::new(Vec::new());
        let result = select_only(candidates, |device| released.borrow_mut().push(device));
        (result, released.into_inner())
    }

    /// What `set_pin_last_changed` writes is what `config()` reads back.
    #[cfg(feature = "untested")]
    #[test]
    fn pin_timestamp_round_trips_through_config() {
        use super::pin_timestamp;
        use crate::{Config, consts::TAG_ADMIN_TIMESTAMP, metadata::AdminData};
        use std::time::{Duration, UNIX_EPOCH};

        let when = UNIX_EPOCH + Duration::from_secs(1_796_000_000);
        let encoded = pin_timestamp(when).expect("fits in four bytes");
        assert_eq!(encoded, 1_796_000_000u32.to_le_bytes());

        let mut admin_data = AdminData::default();
        admin_data
            .set_item(TAG_ADMIN_TIMESTAMP, &encoded)
            .expect("set timestamp");

        let config = Config::from_metadata(&admin_data, None);
        assert_eq!(config.pin_last_changed, Some(when));
    }

    #[cfg(feature = "untested")]
    #[test]
    fn pin_timestamp_outside_the_four_byte_range_is_refused() {
        use super::pin_timestamp;
        use std::time::{Duration, UNIX_EPOCH};

        // Last second that fits (February 2106), then one past it.
        let last = UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX));
        assert_eq!(pin_timestamp(last), Ok([0xff; 4]));
        assert_eq!(
            pin_timestamp(last + Duration::from_secs(1)),
            Err(Error::RangeError)
        );

        // Before the epoch.
        assert_eq!(
            pin_timestamp(UNIX_EPOCH - Duration::from_secs(1)),
            Err(Error::GenericError)
        );
    }

    #[cfg(feature = "untested")]
    #[test]
    fn retry_counts_of_zero_are_refused() {
        use super::check_retry_counts;

        assert_eq!(check_retry_counts(3, 3), Ok(()));
        assert_eq!(check_retry_counts(1, 255), Ok(()));

        assert_eq!(check_retry_counts(0, 3), Err(Error::RangeError));
        assert_eq!(check_retry_counts(3, 0), Err(Error::RangeError));
        assert_eq!(check_retry_counts(0, 0), Err(Error::RangeError));
    }

    #[test]
    fn a_single_device_is_selected() {
        assert_eq!(select(vec![Ok(1)]), (Ok(1), vec![]));
        // Empty readers and other smart cards are skipped.
        assert_eq!(
            select(vec![Err(Error::GenericError), Ok(1), Err(Error::NotFound)]),
            (Ok(1), vec![])
        );
    }

    #[test]
    fn two_devices_are_refused_and_both_released() {
        assert_eq!(
            select(vec![Ok(1), Ok(2), Ok(3)]),
            (Err(Error::MultipleYubiKeys), vec![1, 2])
        );
    }

    /// A busy reader may hold a second YubiKey, so the free one is not
    /// returned, whichever order the readers come in.
    #[test]
    fn a_busy_reader_makes_the_choice_uncertain() {
        assert_eq!(select(vec![Ok(1), Err(BUSY)]), (Err(BUSY), vec![1]));
        assert_eq!(select(vec![Err(BUSY), Ok(1)]), (Err(BUSY), vec![]));
        assert_eq!(select(vec![Err(BUSY)]), (Err(BUSY), vec![]));
    }

    #[test]
    fn nothing_found() {
        assert_eq!(select(vec![]), (Err(Error::NotFound), vec![]));
        assert_eq!(
            select(vec![Err(Error::GenericError)]),
            (Err(Error::NotFound), vec![])
        );
    }

    #[test]
    fn old_firmware_is_reported_only_when_nothing_else_is_usable() {
        assert_eq!(select(vec![Err(OLD_FIRMWARE)]), (Err(OLD_FIRMWARE), vec![]));
        assert_eq!(select(vec![Err(OLD_FIRMWARE), Ok(1)]), (Ok(1), vec![]));
    }

    fn version(major: u8, minor: u8, patch: u8) -> Version {
        Version {
            major,
            minor,
            patch,
        }
    }

    #[test]
    fn firmware_5_7_and_newer_5_x_is_supported() {
        for supported in [
            Version::MIN_SUPPORTED,
            version(5, 7, 0),
            version(5, 7, 4),
            version(5, 8, 0),
            version(5, 255, 255),
        ] {
            assert!(supported.is_supported(), "{supported}");
        }
    }

    #[test]
    fn older_firmware_is_refused() {
        for unsupported in [
            version(5, 6, 255),
            version(5, 4, 3),
            version(5, 2, 7),
            version(5, 0, 0),
            version(4, 3, 5),
            version(4, 255, 255),
            version(3, 5, 0),
            version(0, 0, 0),
        ] {
            assert!(!unsupported.is_supported(), "{unsupported}");
        }
    }

    /// An unknown future major version is refused rather than assumed to
    /// behave like 5.x.
    #[test]
    fn newer_major_version_is_refused() {
        assert!(!version(6, 0, 0).is_supported());
        assert!(!version(6, 7, 0).is_supported());
    }

    #[test]
    fn unsupported_firmware_error_names_both_versions() {
        let message = Error::UnsupportedFirmware {
            version: version(5, 4, 3),
        }
        .to_string();

        assert_eq!(
            message,
            "unsupported YubiKey firmware 5.4.3 (5.7.0 or newer 5.x required)"
        );
    }
}
