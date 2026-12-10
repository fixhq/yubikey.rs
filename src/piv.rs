//! Personal Identity Verification (PIV) cryptographic keys stored in a YubiKey.
//!
//! Support for public-key cryptography using keys stored within the PIV
//! slots of a YubiKey.
//!
//! Supported algorithms:
//!
//! - **Encryption**:
//!   - RSA: `RSA2048`, `RSA3072`, `RSA4096`
//!   - ECC: `ECCP256`, `ECCP384` (NIST curves: P-256, P-384)
//! - **Signatures**:
//!   - RSASSA-PKCS#1v1.5: `RSA2048`, `RSA3072`, `RSA4096`
//!   - ECDSA: `ECCP256`, `ECCP384` (NIST curves: P-256, P-384)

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
    Buffer, ObjectId,
    apdu::{Ins, StatusWords},
    certificate::{self, Certificate},
    error::{Error, Result},
    mgm::MgmAlgorithmId,
    policy::{PinPolicy, TouchPolicy},
    serialization::*,
    yubikey::YubiKey,
};
use elliptic_curve::{PublicKey, sec1::Sec1Point as EcPublicKey};
use log::error;
use p256::NistP256;
use p384::NistP384;
use rsa::{BoxedUint, PublicKey as RsaPublicKey, pkcs8::EncodePublicKey};
use std::{
    fmt::{Display, Formatter},
    str::FromStr,
};
use x509_cert::{
    der::{Decode, asn1::BitString},
    spki::{AlgorithmIdentifier, ObjectIdentifier, SubjectPublicKeyInfoOwned},
};

#[cfg(feature = "untested")]
use zeroize::Zeroizing;

#[cfg(feature = "untested")]
use crate::consts::CB_OBJ_MAX;

#[cfg(feature = "untested")]
use rsa::{PrivateKey as RsaPrivateKey, traits::PrivateKeyParts};

/// PIV Applet Name
pub(crate) const APPLET_NAME: &str = "PIV";

/// PIV Applet ID
pub(crate) const APPLET_ID: &[u8] = &[0xa0, 0x00, 0x00, 0x03, 0x08];

const CB_ECC_POINTP256: usize = 65;
const CB_ECC_POINTP384: usize = 97;

const TAG_RSA_MODULUS: u8 = 0x81;
const TAG_RSA_EXP: u8 = 0x82;
const TAG_ECC_POINT: u8 = 0x86;

/// Algorithm identifier a device reports for a 1024-bit RSA key.
///
/// Recognized so it can be refused by name; see [`AlgorithmId`].
const ALGO_RSA1024: u8 = 0x06;

/// Smallest and largest RSA modulus accepted from a device, in bits.
const RSA_MIN_BITS: usize = 2048;
const RSA_MAX_BITS: usize = 4096;

/// OID for ed25519 and x25519 algorithms
pub const OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");

#[cfg(feature = "untested")]
const KEYDATA_RSA_EXP: u64 = 65537;

/// Slot identifiers.
/// <https://developers.yubico.com/PIV/Introduction/Certificate_slots.html>
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Ord, PartialOrd)]
pub enum SlotId {
    /// This certificate and its associated private key is used to authenticate the card
    /// and the cardholder. This slot is used for things like system login. The end user
    /// PIN is required to perform any private key operations. Once the PIN has been
    /// provided successfully, multiple private key operations may be performed without
    /// additional cardholder consent.
    Authentication,

    /// This certificate and its associated private key is used for digital signatures for
    /// the purpose of document signing, or signing files and executables. The end user
    /// PIN is required to perform any private key operations. The PIN must be submitted
    /// every time immediately before a sign operation, to ensure cardholder participation
    /// for every digital signature generated.
    Signature,

    /// This certificate and its associated private key is used for encryption for the
    /// purpose of confidentiality. This slot is used for things like encrypting e-mails
    /// or files. The end user PIN is required to perform any private key operations. Once
    /// the PIN has been provided successfully, multiple private key operations may be
    /// performed without additional cardholder consent.
    KeyManagement,

    /// This certificate and its associated private key is used to support additional
    /// physical access applications, such as providing physical access to buildings via
    /// PIV-enabled door locks. The end user PIN is NOT required to perform private key
    /// operations for this slot.
    CardAuthentication,

    /// These slots are only available on the YubiKey 4 & 5. They are meant for previously
    /// used Key Management keys to be able to decrypt earlier encrypted documents or
    /// emails. In the YubiKey 4 & 5 all 20 of them are fully available for use.
    Retired(RetiredSlotId),

    /// This slot is only available on YubiKey version 4.3 and newer. It is only used for
    /// attestation of other keys generated on device with instruction `f9`. This slot is
    /// not cleared on reset, but can be overwritten.
    Attestation,

    /// Thse slots are used for management. PIN PUK and Management Key.
    Management(ManagementSlotId),
}

impl TryFrom<u8> for SlotId {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x9a => Ok(SlotId::Authentication),
            0x9c => Ok(SlotId::Signature),
            0x9d => Ok(SlotId::KeyManagement),
            0x9e => Ok(SlotId::CardAuthentication),
            0xf9 => Ok(SlotId::Attestation),
            _ => RetiredSlotId::try_from(value)
                .map(SlotId::Retired)
                .or_else(|_| ManagementSlotId::try_from(value).map(SlotId::Management)),
        }
    }
}

impl From<SlotId> for u8 {
    fn from(slot: SlotId) -> u8 {
        match slot {
            SlotId::Authentication => 0x9a,
            SlotId::Signature => 0x9c,
            SlotId::KeyManagement => 0x9d,
            SlotId::CardAuthentication => 0x9e,
            SlotId::Retired(retired) => retired.into(),
            SlotId::Attestation => 0xf9,
            SlotId::Management(mgmt) => mgmt.into(),
        }
    }
}

impl Display for SlotId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            SlotId::Management(r) => write!(f, "{r:?}"),
            SlotId::Retired(r) => write!(f, "{r:?}"),
            _ => write!(f, "{self:?}"),
        }
    }
}

impl FromStr for SlotId {
    type Err = Error;

    fn from_str(s: &str) -> Result<SlotId> {
        match s {
            "9a" => Ok(SlotId::Authentication),
            "9c" => Ok(SlotId::Signature),
            "9d" => Ok(SlotId::KeyManagement),
            "9e" => Ok(SlotId::CardAuthentication),
            "f9" => Ok(SlotId::Attestation),
            _ => s
                .parse()
                .map(SlotId::Management)
                .or_else(|_| s.parse().map(SlotId::Retired)),
        }
    }
}

impl SlotId {
    /// Returns the [`ObjectId`] of the certificate data object for this slot.
    ///
    /// Management slots (PIN, PUK, management key) hold no certificate and
    /// have no data object, so they return [`Error::ArgumentError`] rather
    /// than the ID of some other slot's certificate.
    pub(crate) fn object_id(self) -> Result<ObjectId> {
        match self {
            SlotId::Authentication => Ok(0x005f_c105),
            SlotId::Signature => Ok(0x005f_c10a),
            SlotId::KeyManagement => Ok(0x005f_c10b),
            SlotId::CardAuthentication => Ok(0x005f_c101),
            SlotId::Retired(retired) => Ok(retired.object_id()),
            SlotId::Attestation => Ok(0x005f_ff01),
            SlotId::Management(_) => Err(Error::ArgumentError),
        }
    }

    /// Returns [`Error::ArgumentError`] unless this slot can hold an
    /// asymmetric key.
    ///
    /// Management slots only identify the PIN, PUK and management key (for
    /// example when reading slot metadata); key generation, import,
    /// attestation, signing and decryption must refuse them.
    pub(crate) fn ensure_key_slot(self) -> Result<()> {
        match self {
            SlotId::Management(_) => Err(Error::ArgumentError),
            _ => Ok(()),
        }
    }
}

/// Retired slot IDs.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RetiredSlotId {
    R1,
    R2,
    R3,
    R4,
    R5,
    R6,
    R7,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    R16,
    R17,
    R18,
    R19,
    R20,
}

impl TryFrom<u8> for RetiredSlotId {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x82 => Ok(RetiredSlotId::R1),
            0x83 => Ok(RetiredSlotId::R2),
            0x84 => Ok(RetiredSlotId::R3),
            0x85 => Ok(RetiredSlotId::R4),
            0x86 => Ok(RetiredSlotId::R5),
            0x87 => Ok(RetiredSlotId::R6),
            0x88 => Ok(RetiredSlotId::R7),
            0x89 => Ok(RetiredSlotId::R8),
            0x8a => Ok(RetiredSlotId::R9),
            0x8b => Ok(RetiredSlotId::R10),
            0x8c => Ok(RetiredSlotId::R11),
            0x8d => Ok(RetiredSlotId::R12),
            0x8e => Ok(RetiredSlotId::R13),
            0x8f => Ok(RetiredSlotId::R14),
            0x90 => Ok(RetiredSlotId::R15),
            0x91 => Ok(RetiredSlotId::R16),
            0x92 => Ok(RetiredSlotId::R17),
            0x93 => Ok(RetiredSlotId::R18),
            0x94 => Ok(RetiredSlotId::R19),
            0x95 => Ok(RetiredSlotId::R20),
            _ => Err(Error::InvalidObject),
        }
    }
}

impl FromStr for RetiredSlotId {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "82" => Ok(RetiredSlotId::R1),
            "83" => Ok(RetiredSlotId::R2),
            "84" => Ok(RetiredSlotId::R3),
            "85" => Ok(RetiredSlotId::R4),
            "86" => Ok(RetiredSlotId::R5),
            "87" => Ok(RetiredSlotId::R6),
            "88" => Ok(RetiredSlotId::R7),
            "89" => Ok(RetiredSlotId::R8),
            "8a" => Ok(RetiredSlotId::R9),
            "8b" => Ok(RetiredSlotId::R10),
            "8c" => Ok(RetiredSlotId::R11),
            "8d" => Ok(RetiredSlotId::R12),
            "8e" => Ok(RetiredSlotId::R13),
            "8f" => Ok(RetiredSlotId::R14),
            "90" => Ok(RetiredSlotId::R15),
            "91" => Ok(RetiredSlotId::R16),
            "92" => Ok(RetiredSlotId::R17),
            "93" => Ok(RetiredSlotId::R18),
            "94" => Ok(RetiredSlotId::R19),
            "95" => Ok(RetiredSlotId::R20),
            _ => Err(Error::InvalidObject),
        }
    }
}

impl From<RetiredSlotId> for u8 {
    fn from(slot: RetiredSlotId) -> u8 {
        match slot {
            RetiredSlotId::R1 => 0x82,
            RetiredSlotId::R2 => 0x83,
            RetiredSlotId::R3 => 0x84,
            RetiredSlotId::R4 => 0x85,
            RetiredSlotId::R5 => 0x86,
            RetiredSlotId::R6 => 0x87,
            RetiredSlotId::R7 => 0x88,
            RetiredSlotId::R8 => 0x89,
            RetiredSlotId::R9 => 0x8a,
            RetiredSlotId::R10 => 0x8b,
            RetiredSlotId::R11 => 0x8c,
            RetiredSlotId::R12 => 0x8d,
            RetiredSlotId::R13 => 0x8e,
            RetiredSlotId::R14 => 0x8f,
            RetiredSlotId::R15 => 0x90,
            RetiredSlotId::R16 => 0x91,
            RetiredSlotId::R17 => 0x92,
            RetiredSlotId::R18 => 0x93,
            RetiredSlotId::R19 => 0x94,
            RetiredSlotId::R20 => 0x95,
        }
    }
}

impl Display for RetiredSlotId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl RetiredSlotId {
    /// Returns the [`ObjectId`] that corresponds to a given [`RetiredSlotId`].
    pub(crate) fn object_id(self) -> ObjectId {
        match self {
            RetiredSlotId::R1 => 0x005f_c10d,
            RetiredSlotId::R2 => 0x005f_c10e,
            RetiredSlotId::R3 => 0x005f_c10f,
            RetiredSlotId::R4 => 0x005f_c110,
            RetiredSlotId::R5 => 0x005f_c111,
            RetiredSlotId::R6 => 0x005f_c112,
            RetiredSlotId::R7 => 0x005f_c113,
            RetiredSlotId::R8 => 0x005f_c114,
            RetiredSlotId::R9 => 0x005f_c115,
            RetiredSlotId::R10 => 0x005f_c116,
            RetiredSlotId::R11 => 0x005f_c117,
            RetiredSlotId::R12 => 0x005f_c118,
            RetiredSlotId::R13 => 0x005f_c119,
            RetiredSlotId::R14 => 0x005f_c11a,
            RetiredSlotId::R15 => 0x005f_c11b,
            RetiredSlotId::R16 => 0x005f_c11c,
            RetiredSlotId::R17 => 0x005f_c11d,
            RetiredSlotId::R18 => 0x005f_c11e,
            RetiredSlotId::R19 => 0x005f_c11f,
            RetiredSlotId::R20 => 0x005f_c120,
        }
    }
}

/// Management slot IDs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Ord, PartialOrd)]
pub enum ManagementSlotId {
    /// Personal Identification Number (PIN).
    Pin,

    /// PIN Unblocking Key (PUK).
    Puk,

    /// Management Key.
    Management,
}

impl TryFrom<u8> for ManagementSlotId {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x80 => Ok(ManagementSlotId::Pin),
            0x81 => Ok(ManagementSlotId::Puk),
            0x9b => Ok(ManagementSlotId::Management),
            _ => Err(Error::InvalidObject),
        }
    }
}

impl FromStr for ManagementSlotId {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "80" => Ok(ManagementSlotId::Pin),
            "81" => Ok(ManagementSlotId::Puk),
            "9b" => Ok(ManagementSlotId::Management),
            _ => Err(Error::InvalidObject),
        }
    }
}

impl From<ManagementSlotId> for u8 {
    fn from(slot: ManagementSlotId) -> u8 {
        match slot {
            ManagementSlotId::Pin => 0x80,
            ManagementSlotId::Puk => 0x81,
            ManagementSlotId::Management => 0x9b,
        }
    }
}

impl Display for ManagementSlotId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Personal Identity Verification (PIV) key slots: every slot that can hold a
/// private key and its certificate.
///
/// The management slots ([`SlotId::Management`]) are not listed. They identify
/// the PIN, PUK and management key for [`metadata`] and hold no key or
/// certificate.
pub const SLOTS: [SlotId; 25] = [
    SlotId::Authentication,
    SlotId::Signature,
    SlotId::KeyManagement,
    SlotId::Attestation,
    SlotId::Retired(RetiredSlotId::R1),
    SlotId::Retired(RetiredSlotId::R2),
    SlotId::Retired(RetiredSlotId::R3),
    SlotId::Retired(RetiredSlotId::R4),
    SlotId::Retired(RetiredSlotId::R5),
    SlotId::Retired(RetiredSlotId::R6),
    SlotId::Retired(RetiredSlotId::R7),
    SlotId::Retired(RetiredSlotId::R8),
    SlotId::Retired(RetiredSlotId::R9),
    SlotId::Retired(RetiredSlotId::R10),
    SlotId::Retired(RetiredSlotId::R11),
    SlotId::Retired(RetiredSlotId::R12),
    SlotId::Retired(RetiredSlotId::R13),
    SlotId::Retired(RetiredSlotId::R14),
    SlotId::Retired(RetiredSlotId::R15),
    SlotId::Retired(RetiredSlotId::R16),
    SlotId::Retired(RetiredSlotId::R17),
    SlotId::Retired(RetiredSlotId::R18),
    SlotId::Retired(RetiredSlotId::R19),
    SlotId::Retired(RetiredSlotId::R20),
    SlotId::CardAuthentication,
];

/// Algorithm identifiers
///
/// 1024-bit RSA is not supported: it offers roughly 80-bit security. A slot
/// that holds such a key is reported as [`Error::NotSupported`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgorithmId {
    /// 2048-bit RSA.
    Rsa2048,

    /// 3072-bit RSA. Requires firmware 5.7 or newer
    Rsa3072,

    /// 4096-bit RSA. Requires firmware 5.7 or newer
    Rsa4096,

    /// ECDSA with the NIST P256 curve.
    EccP256,

    /// ECDSA with the NIST P384 curve.
    EccP384,

    /// ED25519
    Ed25519,

    /// X25519
    X25519,
}

impl TryFrom<u8> for AlgorithmId {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            // Recognized but refused, as opposed to an unknown identifier.
            ALGO_RSA1024 => Err(Error::NotSupported),
            0x07 => Ok(AlgorithmId::Rsa2048),
            0x05 => Ok(AlgorithmId::Rsa3072),
            0x16 => Ok(AlgorithmId::Rsa4096),
            0x11 => Ok(AlgorithmId::EccP256),
            0x14 => Ok(AlgorithmId::EccP384),
            0xE0 => Ok(AlgorithmId::Ed25519),
            0xE1 => Ok(AlgorithmId::X25519),
            _ => Err(Error::AlgorithmError),
        }
    }
}

impl From<AlgorithmId> for u8 {
    fn from(id: AlgorithmId) -> u8 {
        match id {
            AlgorithmId::Rsa2048 => 0x07,
            AlgorithmId::Rsa3072 => 0x05,
            AlgorithmId::Rsa4096 => 0x16,
            AlgorithmId::EccP256 => 0x11,
            AlgorithmId::EccP384 => 0x14,
            AlgorithmId::Ed25519 => 0xE0,
            AlgorithmId::X25519 => 0xE1,
        }
    }
}

impl AlgorithmId {
    /// Writes the `AlgorithmId` in the format the YubiKey expects during key generation.
    pub(crate) fn write(self, writer: &mut TlvWriter<'_>) -> Result<()> {
        writer.write(0x80, &[self.into()])
    }

    #[cfg(feature = "untested")]
    fn get_elem_len(self) -> usize {
        match self {
            AlgorithmId::Rsa2048 => 128,
            AlgorithmId::Rsa3072 => 192,
            AlgorithmId::Rsa4096 => 256,
            AlgorithmId::EccP256 => 32,
            AlgorithmId::EccP384 => 48,
            AlgorithmId::Ed25519 => 32,
            AlgorithmId::X25519 => 32,
        }
    }

    #[cfg(feature = "untested")]
    fn get_param_tag(self) -> u8 {
        match self {
            AlgorithmId::Rsa2048 | AlgorithmId::Rsa3072 | AlgorithmId::Rsa4096 => 0x01,
            AlgorithmId::EccP256 | AlgorithmId::EccP384 => 0x6,
            AlgorithmId::Ed25519 => 0x07,
            AlgorithmId::X25519 => 0x08,
        }
    }
}

/// PIV cryptographic keys stored in a YubiKey
#[derive(Clone, Debug)]
pub struct Key {
    /// Card slot
    slot: SlotId,

    /// Cert
    cert: Certificate,
}

impl Key {
    /// List Personal Identity Verification (PIV) keys stored in a YubiKey.
    ///
    /// A key is listed for every slot in [`SLOTS`] that holds a certificate.
    ///
    /// If any slot cannot be read, or holds something that is not a usable
    /// certificate, the error is returned instead of a list with that slot
    /// left out: a list that silently omits a key is worse than no list. Use
    /// [`Certificate::read`] to look at slots one by one in that case.
    pub fn list(yubikey: &mut YubiKey) -> Result<Vec<Self>> {
        let mut keys = vec![];
        let txn = yubikey.begin_transaction()?;

        for slot in SLOTS {
            let Some(buf) = certificate::read_certificate(&txn, slot)? else {
                continue;
            };

            let cert = Certificate::from_bytes(buf).inspect_err(|e| {
                error!("could not parse the certificate in slot {}: {}", slot, e)
            })?;
            keys.push(Key { slot, cert });
        }

        Ok(keys)
    }

    /// Get the slot ID for this key
    pub fn slot(&self) -> SlotId {
        self.slot
    }

    /// Get the certificate for this key
    pub fn certificate(&self) -> &Certificate {
        &self.cert
    }
}

/// What key generation or import does when the slot already holds a private
/// key.
///
/// The device itself replaces the key without asking, and a replaced private
/// key cannot be recovered, so the caller has to choose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExistingKey {
    /// Keep it: fail with [`Error::SlotOccupied`] and leave the slot untouched.
    Keep,

    /// Replace it. The private key currently in the slot is destroyed.
    Replace,
}

/// Decides whether a key may be written to `slot`.
///
/// `metadata` reads the slot's metadata from the device. It is only called
/// when the existing key is to be kept.
fn check_existing_key(
    slot: SlotId,
    existing_key: ExistingKey,
    metadata: impl FnOnce() -> Result<SlotMetadata>,
) -> Result<()> {
    if existing_key == ExistingKey::Replace {
        return Ok(());
    }

    match metadata() {
        // The device reports no key in this slot.
        Err(Error::NotFound) => Ok(()),
        // A key is there. That includes a key of a type this library refuses
        // or does not know, which the metadata parser reports as an error.
        Ok(_) | Err(Error::NotSupported) | Err(Error::AlgorithmError) => {
            Err(Error::SlotOccupied { slot })
        }
        // Could not find out: do not risk destroying a key.
        Err(e) => Err(e),
    }
}

/// Generate new key.
///
/// `existing_key` says what to do if `slot` already holds a private key. With
/// [`ExistingKey::Keep`] the slot is checked first, inside the same
/// transaction, and [`Error::SlotOccupied`] is returned without changing it.
pub fn generate(
    yubikey: &mut YubiKey,
    slot: SlotId,
    algorithm: AlgorithmId,
    pin_policy: PinPolicy,
    touch_policy: TouchPolicy,
    existing_key: ExistingKey,
) -> Result<SubjectPublicKeyInfoOwned> {
    slot.ensure_key_slot()?;

    let txn = yubikey.begin_transaction()?;

    check_existing_key(slot, existing_key, || txn.get_metadata(slot))?;

    let templ = [0, Ins::GenerateAsymmetric.code(), 0, slot.into()];

    // ac { algorithm, PIN policy, touch policy }: three bytes each at most.
    let mut fields = [0u8; 9];
    let mut fields = TlvWriter::new(&mut fields);
    algorithm.write(&mut fields)?;
    pin_policy.write(&mut fields)?;
    touch_policy.write(&mut fields)?;

    let mut request = [0u8; 11];
    let mut request = TlvWriter::new(&mut request);
    request.write(0xac, fields.written())?;

    let response = txn.transfer_data(&templ, request.written(), 1024)?;

    if !response.is_success() {
        let err_msg = "failed to generate new key";

        match response.status_words() {
            StatusWords::IncorrectSlotError => {
                error!("{} (incorrect slot)", err_msg);
                return Err(Error::KeyError);
            }
            StatusWords::IncorrectParamError => {
                match pin_policy {
                    PinPolicy::Default => match touch_policy {
                        TouchPolicy::Default => error!("{} (algorithm not supported?)", err_msg),
                        _ => error!("{} (touch policy not supported?)", err_msg),
                    },
                    _ => error!("{} (pin policy not supported?)", err_msg),
                }

                return Err(Error::AlgorithmError);
            }
            StatusWords::SecurityStatusError => {
                error!("{} (not authenticated)", err_msg);
                return Err(Error::AuthenticationError);
            }
            other => {
                error!("{} (error {:?})", err_msg, other);
                return Err(Error::GenericError);
            }
        }
    }

    let value = response.data();
    read_public_key(algorithm, value, true)
}

/// A big-endian integer without its leading zero bytes.
#[cfg(feature = "untested")]
fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    bytes.get(zeros..).unwrap_or_default()
}

/// Serializes key components for the import command: one TLV per component,
/// each left-padded with zeros to the component size of `algorithm`, followed
/// by the PIN and touch policies when they are not the defaults.
///
/// The buffer is sized from the algorithm, so the largest key (RSA 4096, five
/// 256-byte components) fits. Leading zero bytes on a component, as DER
/// integer encodings add, are ignored. A component that is still longer than
/// the algorithm allows is refused with [`Error::SizeError`].
#[cfg(feature = "untested")]
pub(crate) fn key_import_data(
    algorithm: AlgorithmId,
    params: &[&[u8]],
    pin_policy: PinPolicy,
    touch_policy: TouchPolicy,
) -> Result<Buffer> {
    let elem_len = algorithm.get_elem_len();
    let param_tag = algorithm.get_param_tag();

    // Every component with its header, plus up to three bytes per policy.
    let capacity = tlv_size(elem_len)
        .and_then(|component| component.checked_mul(params.len()))
        .and_then(|components| components.checked_add(6))
        .ok_or(Error::SizeError)?;
    let mut key_data = Buffer::new(vec![0u8; capacity]);

    let written = {
        let mut writer = TlvWriter::new(&mut key_data);

        for (i, param) in params.iter().enumerate() {
            let param = strip_leading_zeros(param);

            // Also refuses a component longer than the algorithm allows.
            let padding = elem_len.checked_sub(param.len()).ok_or(Error::SizeError)?;

            let tag = u8::try_from(i)
                .ok()
                .and_then(|i| param_tag.checked_add(i))
                .ok_or(Error::SizeError)?;

            writer.write_as(tag, elem_len, |buf| {
                let (zeros, value) = buf.split_at_mut_checked(padding).ok_or(Error::SizeError)?;

                if value.len() != param.len() {
                    return Err(Error::SizeError);
                }

                zeros.fill(0);
                value.copy_from_slice(param);
                Ok(())
            })?;
        }

        pin_policy.write(&mut writer)?;
        touch_policy.write(&mut writer)?;

        writer.len()
    };

    // Only unwritten zero bytes are cut off here.
    key_data.truncate(written);
    Ok(key_data)
}

/// Checks that the primes of an RSA key have the size `algorithm` says.
///
/// Each prime of an n-bit key is n/2 bits. Smaller primes would be padded
/// with zeros and imported as a key of a different size than the slot
/// reports, so a mismatch is refused with [`Error::SizeError`].
#[cfg(feature = "untested")]
fn check_rsa_prime_sizes(algorithm: AlgorithmId, p: &[u8], q: &[u8]) -> Result<()> {
    let prime_len = algorithm.get_elem_len();

    if strip_leading_zeros(p).len() != prime_len || strip_leading_zeros(q).len() != prime_len {
        return Err(Error::SizeError);
    }

    Ok(())
}

#[cfg(feature = "untested")]
fn write_key(
    yubikey: &mut YubiKey,
    slot: SlotId,
    params: Vec<&[u8]>,
    pin_policy: PinPolicy,
    touch_policy: TouchPolicy,
    algorithm: AlgorithmId,
    existing_key: ExistingKey,
) -> Result<()> {
    slot.ensure_key_slot()?;

    let templ = [0, Ins::ImportKey.code(), algorithm.into(), slot.into()];
    let key_data = key_import_data(algorithm, &params, pin_policy, touch_policy)?;

    let txn = yubikey.begin_transaction()?;

    check_existing_key(slot, existing_key, || txn.get_metadata(slot))?;

    let status_words = txn.transfer_data(&templ, &key_data, 256)?.status_words();

    match status_words {
        StatusWords::Success => Ok(()),
        StatusWords::SecurityStatusError => Err(Error::AuthenticationError),
        _ => Err(Error::GenericError),
    }
}

/// The key data that makes up an RSA key.
#[cfg(feature = "untested")]
pub struct RsaKeyData {
    /// The secret prime `p`.
    p: Buffer,
    /// The secret prime, `q`.
    q: Buffer,
    /// D mod (P-1)
    dp: Buffer,
    /// D mod (Q-1)
    dq: Buffer,
    /// Q^-1 mod P
    qinv: Buffer,
}

#[cfg(feature = "untested")]
impl RsaKeyData {
    /// Generates a new RSA key data set from two (randomly generated) secret primes.
    ///
    /// # Returns
    /// - `Ok(key_data)` if `secret_p` and `secret_q` are valid primes.
    /// - `Err(Error::AlgorithmError)` if `secret_p`/`secret_q` are invalid primes.
    pub fn new(secret_p: &[u8], secret_q: &[u8]) -> Result<Self> {
        // Keep the secret primes in `Zeroizing` so the `BoxedUint` temporaries
        // are wiped on drop rather than stranded in freed heap.
        let p = Zeroizing::new(BoxedUint::from_be_slice_vartime(secret_p));
        let q = Zeroizing::new(BoxedUint::from_be_slice_vartime(secret_q));
        // The public exponent is not secret.
        let exp = BoxedUint::from(KEYDATA_RSA_EXP);

        // `RsaPrivateKey` is `ZeroizeOnDrop`, so the copies of `p`/`q` moved in
        // here — and the `dp`/`dq`/`qinv` values it precomputes — are wiped when
        // it drops.
        let mut private_key = RsaPrivateKey::from_p_q((*p).clone(), (*q).clone(), exp)
            .map_err(|_| Error::AlgorithmError)?;
        private_key
            .precompute()
            .map_err(|_| Error::AlgorithmError)?;

        // `retrieve()` returns an owned `BoxedUint`; hold it in `Zeroizing` so it
        // is wiped once serialized. `dp`/`dq` are borrowed from `private_key`,
        // which wipes them itself.
        let qinv = Zeroizing::new(private_key.qinv().ok_or(Error::AlgorithmError)?.retrieve());

        // `Vec::from(Box<[u8]>)` reuses the `to_be_bytes()` allocation instead of
        // copying (unlike `.to_vec()`), so no unwiped byte copy is left behind.
        Ok(RsaKeyData {
            p: Zeroizing::new(Vec::from(p.to_be_bytes())),
            q: Zeroizing::new(Vec::from(q.to_be_bytes())),
            dp: Zeroizing::new(Vec::from(
                private_key.dp().ok_or(Error::AlgorithmError)?.to_be_bytes(),
            )),
            dq: Zeroizing::new(Vec::from(
                private_key.dq().ok_or(Error::AlgorithmError)?.to_be_bytes(),
            )),
            qinv: Zeroizing::new(Vec::from(qinv.to_be_bytes())),
        })
    }
}

/// Imports a private RSA encryption or signing key into the YubiKey.
///
/// `existing_key` says what to do if `slot` already holds a private key; see
/// [`ExistingKey`].
///
/// Errors if `algorithm` isn't `AlgorithmId::Rsa2048`, `AlgorithmId::Rsa3072` or `AlgorithmId::Rsa4096`.
#[cfg(feature = "untested")]
pub fn import_rsa_key(
    yubikey: &mut YubiKey,
    slot: SlotId,
    algorithm: AlgorithmId,
    key_data: RsaKeyData,
    touch_policy: TouchPolicy,
    pin_policy: PinPolicy,
    existing_key: ExistingKey,
) -> Result<()> {
    match algorithm {
        AlgorithmId::Rsa2048 | AlgorithmId::Rsa3072 | AlgorithmId::Rsa4096 => (),
        _ => return Err(Error::AlgorithmError),
    }

    check_rsa_prime_sizes(algorithm, &key_data.p, &key_data.q)?;

    let params = vec![
        key_data.p.as_slice(),
        key_data.q.as_slice(),
        key_data.dp.as_slice(),
        key_data.dq.as_slice(),
        key_data.qinv.as_slice(),
    ];

    write_key(
        yubikey,
        slot,
        params,
        pin_policy,
        touch_policy,
        algorithm,
        existing_key,
    )?;

    Ok(())
}

/// Imports a private ECC encryption or signing key into the YubiKey.
///
/// `existing_key` says what to do if `slot` already holds a private key; see
/// [`ExistingKey`].
///
/// Errors if `algorithm` isn't `AlgorithmId::EccP256` or ` AlgorithmId::EccP384`.
#[cfg(feature = "untested")]
pub fn import_ecc_key(
    yubikey: &mut YubiKey,
    slot: SlotId,
    algorithm: AlgorithmId,
    key_data: &[u8],
    touch_policy: TouchPolicy,
    pin_policy: PinPolicy,
    existing_key: ExistingKey,
) -> Result<()> {
    match algorithm {
        AlgorithmId::EccP256 | AlgorithmId::EccP384 => (),
        _ => return Err(Error::AlgorithmError),
    }

    let params = vec![key_data];

    write_key(
        yubikey,
        slot,
        params,
        pin_policy,
        touch_policy,
        algorithm,
        existing_key,
    )?;

    Ok(())
}

/// Imports a private ECDH/EdDSA encryption or signing key into the YubiKey.
///
/// `existing_key` says what to do if `slot` already holds a private key; see
/// [`ExistingKey`].
///
/// Errors if `algorithm` isn't `AlgorithmId::Ed25519` or ` AlgorithmId::X25519`.
#[cfg(feature = "untested")]
pub fn import_cv_key(
    yubikey: &mut YubiKey,
    slot: SlotId,
    algorithm: AlgorithmId,
    key_data: &[u8],
    touch_policy: TouchPolicy,
    pin_policy: PinPolicy,
    existing_key: ExistingKey,
) -> Result<()> {
    match algorithm {
        AlgorithmId::Ed25519 | AlgorithmId::X25519 => (),
        _ => return Err(Error::AlgorithmError),
    }

    let params = vec![key_data];

    write_key(
        yubikey,
        slot,
        params,
        pin_policy,
        touch_policy,
        algorithm,
        existing_key,
    )?;

    Ok(())
}

/// Generate an attestation certificate for a stored key.
///
/// <https://developers.yubico.com/PIV/Introduction/PIV_attestation.html>
#[cfg(feature = "untested")]
pub fn attest(yubikey: &mut YubiKey, key: SlotId) -> Result<Buffer> {
    key.ensure_key_slot()?;

    let templ = [0, Ins::Attest.code(), key.into(), 0];
    let txn = yubikey.begin_transaction()?;
    let response = txn.transfer_data(&templ, &[], CB_OBJ_MAX)?;

    if !response.is_success() {
        if response.status_words() == StatusWords::NotSupportedError {
            return Err(Error::NotSupported);
        } else {
            return Err(Error::GenericError);
        }
    }

    // Use `first()` so an empty success response returns an error rather than
    // panicking on the index.
    if response.data().first() != Some(&0x30) {
        return Err(Error::GenericError);
    }

    Ok(Buffer::new(response.data().into()))
}

/// Sign data using a PIV key.
pub fn sign_data(
    yubikey: &mut YubiKey,
    raw_in: &[u8],
    algorithm: AlgorithmId,
    key: SlotId,
) -> Result<Buffer> {
    key.ensure_key_slot()?;

    // don't attempt to reselect in crypt operations to avoid problems with PIN_ALWAYS
    let txn = yubikey.begin_transaction_without_reselect()?;

    txn.authenticated_command(raw_in, algorithm, key, false)
}

/// Run the raw RSA private-key operation on `ciphertext` and return the
/// result **with its padding still on**.
///
/// The output is a block the size of the key's modulus that still carries the
/// padding the sender applied (OAEP or PKCS#1 v1.5). It is not the plaintext.
///
/// # Removing the padding is the caller's job, and it is easy to get wrong
///
/// If the code that strips the padding lets an attacker tell valid padding
/// from invalid, through a different error, a different response or a
/// measurable difference in timing, the YubiKey can be used to decrypt or sign
/// messages of the attacker's choosing (Bleichenbacher's attack and its
/// descendants). Use a vetted constant-time implementation, prefer OAEP over
/// PKCS#1 v1.5, and treat every failure the same way.
///
/// `algorithm` must be one of the RSA algorithms; anything else is refused
/// with [`Error::AlgorithmError`]. For elliptic curve keys use
/// [`key_agreement`].
#[cfg(feature = "untested")]
pub fn rsa_decrypt_raw(
    yubikey: &mut YubiKey,
    ciphertext: &[u8],
    algorithm: AlgorithmId,
    key: SlotId,
) -> Result<Buffer> {
    match algorithm {
        AlgorithmId::Rsa2048 | AlgorithmId::Rsa3072 | AlgorithmId::Rsa4096 => (),
        _ => return Err(Error::AlgorithmError),
    }

    private_key_operation(yubikey, ciphertext, algorithm, key)
}

/// Run a Diffie-Hellman key agreement between the key in `key` and
/// `peer_public_key`, and return the raw shared secret.
///
/// `peer_public_key` is an uncompressed SEC1 point (65 bytes for P-256, 97
/// for P-384) or a 32-byte X25519 public key.
///
/// The shared secret is not a key. Feed it through a key derivation function
/// (for example HKDF, together with both public keys) before using it, and do
/// not use it directly for encryption.
///
/// `algorithm` must be `EccP256`, `EccP384` or `X25519`; anything else is
/// refused with [`Error::AlgorithmError`]. For RSA keys use
/// [`rsa_decrypt_raw`].
#[cfg(feature = "untested")]
pub fn key_agreement(
    yubikey: &mut YubiKey,
    peer_public_key: &[u8],
    algorithm: AlgorithmId,
    key: SlotId,
) -> Result<Buffer> {
    match algorithm {
        AlgorithmId::EccP256 | AlgorithmId::EccP384 | AlgorithmId::X25519 => (),
        _ => return Err(Error::AlgorithmError),
    }

    private_key_operation(yubikey, peer_public_key, algorithm, key)
}

/// Shared implementation of [`rsa_decrypt_raw`] and [`key_agreement`].
#[cfg(feature = "untested")]
fn private_key_operation(
    yubikey: &mut YubiKey,
    input: &[u8],
    algorithm: AlgorithmId,
    key: SlotId,
) -> Result<Buffer> {
    key.ensure_key_slot()?;

    // don't attempt to reselect in crypt operations to avoid problems with PIN_ALWAYS
    let txn = yubikey.begin_transaction_without_reselect()?;

    txn.authenticated_command(input, algorithm, key, true)
}

/// Read metadata
pub fn metadata(yubikey: &mut YubiKey, slot: SlotId) -> Result<SlotMetadata> {
    let txn = yubikey.begin_transaction()?;

    txn.get_metadata(slot)
}

/// Metadata from a slot
#[derive(Debug)]
pub struct SlotMetadata {
    /// Algorithm / Type of key
    pub algorithm: SlotAlgorithmId,
    /// PIN and touch policy
    pub policy: Option<(PinPolicy, TouchPolicy)>,
    /// Imported or generated key
    pub origin: Option<Origin>,
    /// Pub key of the key
    pub public: Option<SubjectPublicKeyInfoOwned>,
    /// Whether PIN PUK and management key are default
    pub default: Option<bool>,
    /// Number of retries left
    pub retries: Option<Retries>,
}

impl SlotMetadata {
    /// Attempts remaining for a PIN or PUK slot.
    ///
    /// Returns [`Error::InvalidObject`] if the metadata carries no attempt
    /// counters, which means it does not describe a PIN or PUK.
    pub(crate) fn remaining_retries(&self) -> Result<u8> {
        self.retries
            .as_ref()
            .map(|retries| retries.remaining_count)
            .ok_or(Error::InvalidObject)
    }
}

impl TryFrom<Buffer> for SlotMetadata {
    type Error = Error;

    /// Parses the reply to `GET METADATA`: a sequence of TLV fields.
    ///
    /// The whole buffer must be well-formed fields, and each known field must
    /// have the size its meaning requires; otherwise the result is
    /// [`Error::ParseError`]. Fields with tags this library does not know are
    /// skipped, since newer firmware adds some.
    fn try_from(buf: Buffer) -> Result<Self> {
        let mut metadata = SlotMetadata {
            algorithm: SlotAlgorithmId::PinPuk,
            policy: None,
            origin: None,
            public: None,
            default: None,
            retries: None,
        };

        let mut rest = &buf[..];

        // A reply with no fields at all describes nothing.
        if rest.is_empty() {
            return Err(Error::ParseError);
        }

        while !rest.is_empty() {
            let (next, tlv) = Tlv::parse(rest).map_err(|_| Error::ParseError)?;
            rest = next;

            match (tlv.tag, tlv.value) {
                (1, &[algorithm]) => {
                    metadata.algorithm = SlotAlgorithmId::try_from(algorithm)?;
                }
                (2, &[pin, touch]) => {
                    metadata.policy = Some((
                        PinPolicy::try_from(pin).map_err(|_| Error::ParseError)?,
                        TouchPolicy::try_from(touch).map_err(|_| Error::ParseError)?,
                    ));
                }
                (3, &[origin]) => {
                    metadata.origin =
                        Some(Origin::try_from(origin).map_err(|_| Error::ParseError)?);
                }
                // The public key can only be read once the algorithm field
                // has said what kind of key it is.
                (4, public) => match metadata.algorithm {
                    SlotAlgorithmId::Asymmetric(algorithm) => {
                        metadata.public = Some(read_public_key(algorithm, public, false)?);
                    }
                    _ => return Err(Error::ParseError),
                },
                (5, &[default]) => metadata.default = Some(default == 1),
                (6, &[retry_count, remaining_count]) => {
                    metadata.retries = Some(Retries {
                        retry_count,
                        remaining_count,
                    });
                }
                // A known field with a value of the wrong size.
                (1..=6, _) => return Err(Error::ParseError),
                // New unsupported tags
                // https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/metadata.html
                _ => (),
            }
        }

        Ok(metadata)
    }
}

/// Attempt counters of a PIN or PUK.
#[derive(Debug, PartialEq, Eq)]
pub struct Retries {
    /// Total number of attempts allowed
    pub retry_count: u8,
    /// Remaining attempts
    pub remaining_count: u8,
}

/// Origin of a slot
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Origin {
    /// The key has been imported
    Imported,
    /// The key has been generated on the YubiKey
    Generated,
}

impl TryFrom<u8> for Origin {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Origin::Generated),
            2 => Ok(Origin::Imported),
            _ => Err(Error::GenericError),
        }
    }
}

pub(crate) fn read_public_key(
    algorithm: AlgorithmId,
    input: &[u8],
    skip_asn1_tag: bool,
) -> Result<SubjectPublicKeyInfoOwned> {
    // When it comes from `GENERATE`, the key is wrapped in an ASN.1 TLV with
    // the two-byte tag 0x7f 0x49 (application, constructed, 0x49), which
    // `skip_asn1_tag` steps over. Slot metadata carries the key without it.
    match algorithm {
        AlgorithmId::X25519 | AlgorithmId::Ed25519 => {
            // 2-byte ASN.1 tag, 1-byte length (because all supported EC pubkey lengths
            // are shorter than 128 bytes, fitting into a definite short ASN.1 length).
            let data = if skip_asn1_tag {
                input.get(3..).ok_or(Error::SizeError)?
            } else {
                input
            };

            let (_, tlv) = Tlv::parse(data)?;
            let pk_data: [u8; 32] = tlv.value.try_into().map_err(|_| Error::InvalidObject)?;

            match algorithm {
                AlgorithmId::Ed25519 => SubjectPublicKeyInfoOwned::from_der(
                    ed25519_dalek::VerifyingKey::from_bytes(&pk_data)
                        .map_err(|_| Error::InvalidObject)?
                        .to_public_key_der()
                        .map_err(|_| Error::InvalidObject)?
                        .as_bytes(),
                )
                .map_err(|_| Error::InvalidObject),
                AlgorithmId::X25519 => Ok(SubjectPublicKeyInfoOwned {
                    algorithm: AlgorithmIdentifier {
                        oid: OID_X25519,
                        parameters: None,
                    },
                    subject_public_key: BitString::from_bytes(
                        x25519_dalek::PublicKey::from(pk_data).as_bytes(),
                    )
                    .map_err(|_| Error::InvalidObject)?,
                }),
                _ => Err(Error::AlgorithmError),
            }
        }
        AlgorithmId::Rsa2048 | AlgorithmId::Rsa3072 | AlgorithmId::Rsa4096 => {
            // It appears that the inner application-specific value returned by the
            // YubiKey is constructed such that RSA pubkeys can be parsed in two ways:
            //
            // - Use a full ASN.1 parser on the entire datastructure:
            //
            //     RSA 2048:
            //     [127, 73, 130, 1, 9, 129, 130, 1, 0, [ 256 octets ], 130,  3, 1, 0, 1]
            //     | tag   | len:265  |0x81| len:256  |    modulus    |0x82|len3|  exp  |
            //
            // - Skip the first 5 bytes and parse the two inner TLVs:
            //
            //     RSA 2048:
            //     [127, 73, 130, 1, 9, 129, 130, 1, 0, [ 256 octets ], 130,  3, 1, 0, 1]
            //     |                  |0x81| len:256  |    modulus    |0x82|len3|  exp  |
            //
            // Because of the above, treat this for now as a 2-byte ASN.1 tag with a
            // 3-byte length.
            let data = if skip_asn1_tag {
                input.get(5..).ok_or(Error::SizeError)?
            } else {
                input
            };

            let (data, modulus_tlv) = Tlv::parse(data)?;
            if modulus_tlv.tag != TAG_RSA_MODULUS {
                error!("Failed to parse public key structure (modulus)");
                return Err(Error::ParseError);
            }
            let modulus = modulus_tlv.value.to_vec();

            let (_, exp_tlv) = Tlv::parse(data)?;
            if exp_tlv.tag != TAG_RSA_EXP {
                error!("failed to parse public key structure (public exponent)");
                return Err(Error::ParseError);
            }
            let exp = exp_tlv.value.to_vec();

            // The size limits refuse a device-supplied modulus outside the
            // key sizes this library supports (in particular anything below
            // 2048 bits).
            let pubkey = RsaPublicKey::new_with_size_limits(
                BoxedUint::from_be_slice_vartime(&modulus),
                BoxedUint::from_be_slice_vartime(&exp),
                RSA_MIN_BITS..=RSA_MAX_BITS,
            )
            .map_err(|_| Error::InvalidObject)?;
            Ok(SubjectPublicKeyInfoOwned::from_der(
                pubkey
                    .to_public_key_der()
                    .map_err(|_| Error::ParseError)?
                    .as_bytes(),
            )?)
        }
        AlgorithmId::EccP256 | AlgorithmId::EccP384 => {
            // 2-byte ASN.1 tag, 1-byte length (because all supported EC pubkey lengths
            // are shorter than 128 bytes, fitting into a definite short ASN.1 length).
            let data = if skip_asn1_tag {
                input.get(3..).ok_or(Error::SizeError)?
            } else {
                input
            };

            let len = if let AlgorithmId::EccP256 = algorithm {
                CB_ECC_POINTP256
            } else {
                CB_ECC_POINTP384
            };

            let (_, tlv) = Tlv::parse(data)?;

            if tlv.tag != TAG_ECC_POINT {
                error!("failed to parse public key structure");
                return Err(Error::ParseError);
            }

            // the curve point should always be determined by the curve
            if tlv.value.len() != len {
                error!("unexpected length");
                return Err(Error::AlgorithmError);
            }

            let point = tlv.value.to_vec();

            let pubkey = match algorithm {
                AlgorithmId::EccP256 => PublicKey::<NistP256>::try_from(
                    EcPublicKey::<NistP256>::from_bytes(point).map_err(|_| Error::InvalidObject)?,
                )
                .map_err(|_| Error::InvalidObject)?
                .to_public_key_der(),
                AlgorithmId::EccP384 => PublicKey::<NistP384>::try_from(
                    EcPublicKey::<NistP384>::from_bytes(point).map_err(|_| Error::InvalidObject)?,
                )
                .map_err(|_| Error::InvalidObject)?
                .to_public_key_der(),
                _ => return Err(Error::AlgorithmError),
            }
            .map_err(|_| Error::InvalidObject)?;

            Ok(SubjectPublicKeyInfoOwned::from_der(pubkey.as_bytes())?)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Algorithms as reported by the metadata command.
pub enum SlotAlgorithmId {
    /// Used on PIN and PUK slots.
    PinPuk,
    /// Used on the key management slot.
    Management(MgmAlgorithmId),
    /// Used on all other slots.
    Asymmetric(AlgorithmId),
}

impl TryFrom<u8> for SlotAlgorithmId {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0xff => Ok(SlotAlgorithmId::PinPuk),
            oth => match MgmAlgorithmId::try_from(oth) {
                Ok(alg) => Ok(SlotAlgorithmId::Management(alg)),
                // A recognized management algorithm this library refuses
                // (3DES): report that, rather than trying it as a key type.
                Err(Error::NotSupported) => Err(Error::NotSupported),
                Err(_) => AlgorithmId::try_from(oth).map(SlotAlgorithmId::Asymmetric),
            },
        }
    }
}

impl From<SlotAlgorithmId> for u8 {
    fn from(id: SlotAlgorithmId) -> u8 {
        match id {
            SlotAlgorithmId::PinPuk => 0xff,
            SlotAlgorithmId::Management(oth) => oth.into(),
            SlotAlgorithmId::Asymmetric(oth) => oth.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AlgorithmId, ExistingKey, ManagementSlotId, Retries, SLOTS, SlotAlgorithmId, SlotId,
        SlotMetadata, check_existing_key,
    };
    use crate::{Buffer, Error, MgmAlgorithmId, Result};
    use std::{cell::Cell, collections::HashSet};

    const SLOT: SlotId = SlotId::Signature;

    /// RSA 4096 has five 256-byte components, which used to overflow a fixed
    /// 1024-byte buffer.
    #[cfg(feature = "untested")]
    #[test]
    fn rsa_4096_key_fits_the_import_buffer() {
        use super::{PinPolicy, TouchPolicy, key_import_data};

        let component = [0x80u8; 256];
        let data = key_import_data(
            AlgorithmId::Rsa4096,
            &[&component[..]; 5],
            PinPolicy::Default,
            TouchPolicy::Default,
        )
        .expect("five 256-byte components fit");

        // Each component: tag, 82 01 00, 256 bytes.
        assert_eq!(data.len(), 5 * (1 + 3 + 256));
        for (i, tag) in (0x01u8..=0x05).enumerate() {
            let start = i * 260;
            assert_eq!(&data[start..start + 4], &[tag, 0x82, 0x01, 0x00]);
            assert_eq!(&data[start + 4..start + 260], &component);
        }
    }

    #[cfg(feature = "untested")]
    #[test]
    fn import_components_are_padded_and_policies_appended() {
        use super::{PinPolicy, TouchPolicy, key_import_data};

        // A 31-byte P-256 scalar is left-padded to 32 bytes.
        let short = [0x11u8; 31];
        let data = key_import_data(
            AlgorithmId::EccP256,
            &[&short],
            PinPolicy::Once,
            TouchPolicy::Always,
        )
        .expect("fits");

        let mut expected = vec![0x06, 0x20, 0x00];
        expected.extend_from_slice(&short);
        expected.extend_from_slice(&[0xaa, 0x01, 0x02, 0xab, 0x01, 0x02]);
        assert_eq!(data.to_vec(), expected);
    }

    /// A leading zero byte, as a DER integer carries, does not make a
    /// component too long.
    #[cfg(feature = "untested")]
    #[test]
    fn leading_zeros_on_import_components_are_ignored() {
        use super::{PinPolicy, TouchPolicy, key_import_data};

        let mut with_zero = vec![0x00];
        with_zero.extend_from_slice(&[0x22u8; 32]);

        let data = key_import_data(
            AlgorithmId::EccP256,
            &[&with_zero],
            PinPolicy::Default,
            TouchPolicy::Default,
        )
        .expect("fits once the zero is dropped");

        let mut expected = vec![0x06, 0x20];
        expected.extend_from_slice(&[0x22u8; 32]);
        assert_eq!(data.to_vec(), expected);
    }

    #[cfg(feature = "untested")]
    #[test]
    fn oversized_import_component_is_refused() {
        use super::{PinPolicy, TouchPolicy, key_import_data};

        let too_long = [0x33u8; 33];
        assert_eq!(
            key_import_data(
                AlgorithmId::EccP256,
                &[&too_long],
                PinPolicy::Default,
                TouchPolicy::Default,
            )
            .err(),
            Some(Error::SizeError)
        );
    }

    /// A 2048-bit key's primes must not be imported as an "RSA 4096" key.
    #[cfg(feature = "untested")]
    #[test]
    fn rsa_primes_must_match_the_algorithm() {
        use super::check_rsa_prime_sizes;

        let prime_1024 = [0xc3u8; 128];
        let prime_2048 = [0xc3u8; 256];

        assert_eq!(
            check_rsa_prime_sizes(AlgorithmId::Rsa2048, &prime_1024, &prime_1024),
            Ok(())
        );
        assert_eq!(
            check_rsa_prime_sizes(AlgorithmId::Rsa4096, &prime_2048, &prime_2048),
            Ok(())
        );

        assert_eq!(
            check_rsa_prime_sizes(AlgorithmId::Rsa4096, &prime_1024, &prime_1024),
            Err(Error::SizeError)
        );
        assert_eq!(
            check_rsa_prime_sizes(AlgorithmId::Rsa2048, &prime_2048, &prime_1024),
            Err(Error::SizeError)
        );

        // Leading zeros do not count toward the size.
        let mut padded = vec![0x00; 8];
        padded.extend_from_slice(&prime_1024);
        assert_eq!(
            check_rsa_prime_sizes(AlgorithmId::Rsa2048, &padded, &prime_1024),
            Ok(())
        );
    }

    /// PIN metadata as the device returns it: algorithm `ff`, "is default"
    /// flag, then total and remaining attempts.
    #[test]
    fn pin_metadata_gives_remaining_attempts() {
        let raw = Buffer::new(vec![
            0x01, 0x01, 0xff, 0x05, 0x01, 0x01, 0x06, 0x02, 0x03, 0x02,
        ]);
        let metadata = SlotMetadata::try_from(raw).expect("well-formed PIN metadata");

        assert_eq!(metadata.algorithm, SlotAlgorithmId::PinPuk);
        assert_eq!(metadata.default, Some(true));
        assert_eq!(
            metadata.retries,
            Some(Retries {
                retry_count: 3,
                remaining_count: 2,
            })
        );
        assert_eq!(metadata.remaining_retries(), Ok(2));
    }

    #[test]
    fn blocked_pin_has_zero_remaining_attempts() {
        let raw = Buffer::new(vec![0x01, 0x01, 0xff, 0x06, 0x02, 0x03, 0x00]);
        let metadata = SlotMetadata::try_from(raw).expect("well-formed PIN metadata");

        assert_eq!(metadata.remaining_retries(), Ok(0));
    }

    fn parse_metadata(raw: &[u8]) -> Result<SlotMetadata> {
        SlotMetadata::try_from(Buffer::new(raw.to_vec()))
    }

    #[test]
    fn key_slot_metadata_fields_are_read() {
        use super::Origin;
        use crate::{PinPolicy, TouchPolicy};

        // P-256, PIN once, touch never, generated on the device, plus a
        // field with a tag from newer firmware that is skipped.
        let metadata = parse_metadata(&[
            0x01, 0x01, 0x11, 0x02, 0x02, 0x02, 0x01, 0x03, 0x01, 0x01, 0x7e, 0x02, 0xaa, 0xbb,
        ])
        .expect("well-formed metadata");

        assert_eq!(
            metadata.algorithm,
            SlotAlgorithmId::Asymmetric(AlgorithmId::EccP256)
        );
        assert_eq!(metadata.policy, Some((PinPolicy::Once, TouchPolicy::Never)));
        assert_eq!(metadata.origin, Some(Origin::Generated));
        assert!(metadata.public.is_none());
        assert_eq!(metadata.retries, None);
    }

    /// Anything after the last well-formed field used to be ignored.
    #[test]
    fn metadata_with_trailing_garbage_is_refused() {
        let valid = [0x01, 0x01, 0xff, 0x06, 0x02, 0x03, 0x03];
        assert!(parse_metadata(&valid).is_ok());

        for garbage in [&[0x05][..], &[0x05, 0x04, 0x01], &[0xff]] {
            let mut raw = valid.to_vec();
            raw.extend_from_slice(garbage);
            assert_eq!(parse_metadata(&raw).err(), Some(Error::ParseError));
        }

        assert_eq!(parse_metadata(&[]).err(), Some(Error::ParseError));
    }

    #[test]
    fn metadata_field_of_the_wrong_size_is_refused() {
        for raw in [
            &[0x01, 0x00][..],                           // algorithm: empty
            &[0x01, 0x02, 0x11, 0x11],                   // algorithm: two bytes
            &[0x01, 0x01, 0x11, 0x02, 0x01, 0x02],       // policy: one byte
            &[0x01, 0x01, 0x11, 0x03, 0x02, 0x01, 0x01], // origin: two bytes
            &[0x01, 0x01, 0xff, 0x05, 0x00],             // default flag: empty
            &[0x01, 0x01, 0xff, 0x06, 0x01, 0x03],       // retries: one byte
            &[0x01, 0x01, 0x11, 0x02, 0x02, 0x09, 0x01], // policy: unknown PIN policy
            &[0x01, 0x01, 0xff, 0x04, 0x01, 0x00],       // public key on a PIN slot
        ] {
            assert_eq!(
                parse_metadata(raw).err(),
                Some(Error::ParseError),
                "{raw:02x?}"
            );
        }
    }

    /// Metadata of a key slot has no attempt counters.
    #[test]
    fn key_metadata_has_no_attempt_counters() {
        let metadata = occupied().expect("metadata");
        assert_eq!(metadata.remaining_retries(), Err(Error::InvalidObject));
    }

    fn occupied() -> Result<SlotMetadata> {
        Ok(SlotMetadata {
            algorithm: SlotAlgorithmId::Asymmetric(AlgorithmId::EccP256),
            policy: None,
            origin: None,
            public: None,
            default: None,
            retries: None,
        })
    }

    #[test]
    fn keep_refuses_an_occupied_slot() {
        assert_eq!(
            check_existing_key(SLOT, ExistingKey::Keep, occupied),
            Err(Error::SlotOccupied { slot: SLOT })
        );
    }

    #[test]
    fn keep_allows_an_empty_slot() {
        assert_eq!(
            check_existing_key(SLOT, ExistingKey::Keep, || Err(Error::NotFound)),
            Ok(())
        );
    }

    /// A key of a type this library refuses (RSA-1024) or does not know still
    /// occupies the slot.
    #[test]
    fn keep_refuses_a_slot_holding_an_unsupported_key() {
        for error in [Error::NotSupported, Error::AlgorithmError] {
            assert_eq!(
                check_existing_key(SLOT, ExistingKey::Keep, || Err(error)),
                Err(Error::SlotOccupied { slot: SLOT })
            );
        }
    }

    /// If the slot cannot be inspected, nothing is written.
    #[test]
    fn keep_fails_closed_when_the_slot_cannot_be_read() {
        for error in [Error::GenericError, Error::ParseError, Error::SizeError] {
            assert_eq!(
                check_existing_key(SLOT, ExistingKey::Keep, || Err(error)),
                Err(error)
            );
        }
    }

    #[test]
    fn replace_does_not_inspect_the_slot() {
        let inspected = Cell::new(false);

        let result = check_existing_key(SLOT, ExistingKey::Replace, || {
            inspected.set(true);
            occupied()
        });

        assert_eq!(result, Ok(()));
        assert!(!inspected.get());
    }

    /// 1024-bit RSA (0x06) and a 3DES management key (0x03) are known and
    /// refused; an unknown identifier is a different error.
    #[test]
    fn weak_algorithms_are_recognized_and_refused() {
        assert_eq!(AlgorithmId::try_from(0x06), Err(Error::NotSupported));
        assert_eq!(SlotAlgorithmId::try_from(0x06), Err(Error::NotSupported));
        assert_eq!(SlotAlgorithmId::try_from(0x03), Err(Error::NotSupported));

        assert_eq!(AlgorithmId::try_from(0x99), Err(Error::AlgorithmError));
        assert_eq!(SlotAlgorithmId::try_from(0x99), Err(Error::AlgorithmError));
    }

    #[test]
    fn slot_algorithms_are_classified() {
        assert_eq!(SlotAlgorithmId::try_from(0xff), Ok(SlotAlgorithmId::PinPuk));
        assert_eq!(
            SlotAlgorithmId::try_from(0x0a),
            Ok(SlotAlgorithmId::Management(MgmAlgorithmId::Aes192))
        );
        assert_eq!(
            SlotAlgorithmId::try_from(0x07),
            Ok(SlotAlgorithmId::Asymmetric(AlgorithmId::Rsa2048))
        );
        assert_eq!(
            SlotAlgorithmId::try_from(0xe0),
            Ok(SlotAlgorithmId::Asymmetric(AlgorithmId::Ed25519))
        );
    }

    #[test]
    fn asymmetric_algorithm_ids_round_trip() {
        for algorithm in [
            AlgorithmId::Rsa2048,
            AlgorithmId::Rsa3072,
            AlgorithmId::Rsa4096,
            AlgorithmId::EccP256,
            AlgorithmId::EccP384,
            AlgorithmId::Ed25519,
            AlgorithmId::X25519,
        ] {
            assert_eq!(AlgorithmId::try_from(u8::from(algorithm)), Ok(algorithm));
        }
    }

    const MANAGEMENT_SLOTS: [SlotId; 3] = [
        SlotId::Management(ManagementSlotId::Pin),
        SlotId::Management(ManagementSlotId::Puk),
        SlotId::Management(ManagementSlotId::Management),
    ];

    #[test]
    fn slots_have_unique_object_ids() {
        let mut seen = HashSet::new();
        for slot in SLOTS {
            let object_id = slot.object_id().expect("key slot has a certificate object");
            assert!(
                seen.insert(object_id),
                "{slot} shares object ID {object_id:#x} with another slot"
            );
        }
        assert_eq!(seen.len(), SLOTS.len());
    }

    #[test]
    fn slots_have_unique_slot_bytes() {
        let bytes: HashSet<u8> = SLOTS.iter().map(|&slot| slot.into()).collect();
        assert_eq!(bytes.len(), SLOTS.len());
    }

    #[test]
    fn slots_are_all_key_slots() {
        for slot in SLOTS {
            assert_eq!(slot.ensure_key_slot(), Ok(()), "{slot}");
        }
    }

    #[test]
    fn management_slots_have_no_certificate_object() {
        for slot in MANAGEMENT_SLOTS {
            assert!(!SLOTS.contains(&slot), "{slot} must not be listed in SLOTS");
            assert_eq!(slot.object_id(), Err(Error::ArgumentError), "{slot}");
            assert_eq!(slot.ensure_key_slot(), Err(Error::ArgumentError), "{slot}");
        }
    }
}
