//! X.509 certificate support.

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
    Buffer,
    consts::CB_OBJ_MAX,
    error::{Error, Result},
    piv::SlotId,
    serialization::*,
    transaction::Transaction,
    yubikey::YubiKey,
};
use log::error;
use x509_cert::{
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    der::{Decode, Encode, referenced::OwnedToRef},
    name::Name,
    serial_number::SerialNumber,
    spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef},
    time::Validity,
};

const TAG_CERT: u8 = 0x70;
const TAG_CERT_COMPRESS: u8 = 0x71;
const TAG_CERT_LRC: u8 = 0xFE;

/// Information about how a [`Certificate`] is stored within a YubiKey.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertInfo {
    /// The certificate is uncompressed.
    Uncompressed,

    /// The certificate is gzip-compressed.
    ///
    /// Not supported. Writing with this value is refused with
    /// [`Error::NotSupported`] rather than storing uncompressed data labeled as
    /// compressed, and reading a certificate another tool stored compressed
    /// returns the same error.
    Gzip,
}

impl TryFrom<u8> for CertInfo {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x00 => Ok(CertInfo::Uncompressed),
            0x01 => Ok(CertInfo::Gzip),
            _ => Err(Error::InvalidObject),
        }
    }
}

impl From<CertInfo> for u8 {
    fn from(certinfo: CertInfo) -> u8 {
        match certinfo {
            CertInfo::Uncompressed => 0x00,
            CertInfo::Gzip => 0x01,
        }
    }
}

/// Certificates
#[derive(Clone, Debug)]
pub struct Certificate {
    /// Inner certificate
    pub cert: x509_cert::Certificate,
}

impl Certificate {
    /// Creates a new self-signed certificate for the given key. Writes the resulting
    /// certificate to the slot before returning it.
    ///
    /// `extensions` is optional; if empty, no extensions will be included. Due to the
    /// need for an `O: Oid` type parameter, users who do not have any extensions should
    /// use the workaround `let extensions: &[x509_cert::Extension<'_, &[u64]>] = &[];`.
    pub fn generate_self_signed<F, KT: yubikey_signer::KeyType>(
        yubikey: &mut YubiKey,
        key: SlotId,
        serial: SerialNumber,
        validity: Validity,
        subject: Name,
        subject_pki: SubjectPublicKeyInfoOwned,
        extensions: F,
    ) -> Result<Self>
    where
        F: FnOnce(&mut CertificateBuilder<SelfSigned>) -> der::Result<()>,
    {
        let signer =
            yubikey_signer::Signer::<'_, KT>::new(yubikey, key, subject_pki.owned_to_ref())?;
        let mut builder =
            CertificateBuilder::new(SelfSigned { subject }, serial, validity, subject_pki)
                .map_err(|_| Error::KeyError)?;

        // Add custom extensions
        extensions(&mut builder)?;

        let cert = builder.build(&signer).map_err(|_| Error::KeyError)?;
        let cert = Self { cert };
        cert.write(yubikey, key, CertInfo::Uncompressed)?;

        Ok(cert)
    }

    /// Read a certificate from the given slot in the YubiKey.
    ///
    /// Returns [`Error::NotFound`] if the slot holds no certificate. Any other
    /// error means the slot could not be read or its contents could not be
    /// understood; it does not mean the slot is empty.
    pub fn read(yubikey: &mut YubiKey, slot: SlotId) -> Result<Self> {
        let txn = yubikey.begin_transaction()?;
        let buf = read_certificate(&txn, slot)?.ok_or(Error::NotFound)?;

        Self::from_bytes(buf)
    }

    /// Write this certificate into the YubiKey in the given slot.
    ///
    /// `certinfo` must be [`CertInfo::Uncompressed`]; see [`CertInfo::Gzip`].
    pub fn write(&self, yubikey: &mut YubiKey, slot: SlotId, certinfo: CertInfo) -> Result<()> {
        let txn = yubikey.begin_transaction()?;
        let data = self.cert.to_der().map_err(|_| Error::InvalidObject)?;
        write_certificate(&txn, slot, Some(&data), certinfo)
    }

    /// Delete a certificate located at the given slot of the given YubiKey
    #[cfg(feature = "untested")]
    pub fn delete(yubikey: &mut YubiKey, slot: SlotId) -> Result<()> {
        let txn = yubikey.begin_transaction()?;
        write_certificate(&txn, slot, None, CertInfo::Uncompressed)
    }

    /// Initialize a local certificate struct from the given bytebuffer
    pub fn from_bytes(cert: impl Into<Buffer>) -> Result<Self> {
        let cert = cert.into();

        if cert.is_empty() {
            error!("certificate cannot be empty");
            return Err(Error::SizeError);
        }

        x509_cert::Certificate::from_der(&cert)
            .map(|cert| Self { cert })
            .map_err(|_| Error::InvalidObject)
    }

    /// Returns the Issuer field of the certificate.
    pub fn issuer(&self) -> String {
        self.cert.tbs_certificate().issuer().to_string()
    }

    /// Returns the SubjectName field of the certificate.
    pub fn subject(&self) -> String {
        self.cert.tbs_certificate().subject().to_string()
    }

    /// Returns the SubjectPublicKeyInfo field of the certificate.
    pub fn subject_pki(&self) -> SubjectPublicKeyInfoRef<'_> {
        self.cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref()
    }
}

/// A [`BuilderProfile`] for self-signed certificates.
///
/// This profile has no default extensions.
pub struct SelfSigned {
    subject: Name,
}

impl BuilderProfile for SelfSigned {
    fn get_issuer(&self, subject: &Name) -> Name {
        // RFC 5280 Section 3.2:
        //
        // > Self-issued certificates are CA certificates in which the issuer and subject
        // > are the same entity. [..] Self-signed certificates are self-issued
        // > certificates where the digital signature may be verified by the public key
        // > bound into the certificate.
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        Ok(vec![])
    }
}

/// Read the certificate stored for `slot`.
///
/// `Ok(None)` means the slot holds no certificate. A failure to read the slot
/// or to make sense of what it holds is an error, never `None`: reporting it
/// as "nothing there" would hide a certificate that exists.
pub(crate) fn read_certificate(txn: &Transaction<'_>, slot: SlotId) -> Result<Option<Buffer>> {
    let object_id = slot.object_id()?;

    match txn.fetch_object(object_id) {
        Ok(object) => parse_certificate_object(object)
            .inspect_err(|e| error!("could not read the certificate in slot {}: {}", slot, e)),
        Err(Error::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Extracts the certificate from the contents of a certificate data object.
///
/// `Ok(None)` means the object holds no certificate: it is empty, or its
/// certificate field is.
pub(crate) fn parse_certificate_object(object: Buffer) -> Result<Option<Buffer>> {
    // An object that was deleted comes back as a zero-length value.
    let Some(&first) = object.first() else {
        return Ok(None);
    };

    // Not wrapped in the usual fields: pass it on as it is and let the
    // certificate parser decide.
    if first != TAG_CERT {
        return Ok(Some(object));
    }

    // Say why a compressed certificate cannot be read, instead of letting it
    // fail later as an unparsable certificate.
    if compression_marker(&object) == CertInfo::Gzip {
        return Err(Error::NotSupported);
    }

    let certificate = Tlv::parse_single(object, TAG_CERT)?;

    Ok((!certificate.is_empty()).then_some(certificate))
}

/// Reads the compression marker that follows the certificate in a certificate
/// data object.
///
/// A missing or unreadable marker counts as uncompressed. That is safe: the
/// marker only decides which error a compressed certificate gets, because
/// compressed bytes never parse as a certificate.
pub(crate) fn compression_marker(object: &[u8]) -> CertInfo {
    let Ok((mut rest, _certificate)) = Tlv::parse(object) else {
        return CertInfo::Uncompressed;
    };

    while let Ok((next, tlv)) = Tlv::parse(rest) {
        if tlv.tag == TAG_CERT_COMPRESS {
            return tlv
                .value
                .first()
                .and_then(|&value| CertInfo::try_from(value).ok())
                .unwrap_or(CertInfo::Uncompressed);
        }

        rest = next;
    }

    CertInfo::Uncompressed
}

/// Builds the contents of a certificate data object: the certificate, the
/// compression marker and the (empty) error detection code.
pub(crate) fn certificate_object(der: &[u8], certinfo: CertInfo) -> Result<Vec<u8>> {
    // The certificate is stored as given, so labeling it as compressed would
    // leave an object other tools cannot read.
    if certinfo == CertInfo::Gzip {
        return Err(Error::NotSupported);
    }

    let mut buf = vec![0u8; CB_OBJ_MAX];

    let written = {
        let mut writer = TlvWriter::new(&mut buf);
        writer.write(TAG_CERT, der)?;
        writer.write(TAG_CERT_COMPRESS, &[certinfo.into()])?;
        writer.write(TAG_CERT_LRC, &[])?;
        writer.len()
    };

    buf.truncate(written);
    Ok(buf)
}

/// Write certificate
pub(crate) fn write_certificate(
    txn: &Transaction<'_>,
    slot: SlotId,
    data: Option<&[u8]>,
    certinfo: CertInfo,
) -> Result<()> {
    let object_id = slot.object_id()?;

    if let Some(data) = data {
        txn.save_object(object_id, &certificate_object(data, certinfo)?)
    } else {
        txn.save_object(object_id, &[])
    }
}

pub mod yubikey_signer {
    //! Signer implementation for yubikey

    use crate::{
        YubiKey,
        error::{Error, Result},
        piv::AlgorithmId,
        piv::{SlotId, sign_data},
    };
    use der::{
        Encode, Sequence,
        asn1::{Any, OctetString},
        oid::db::rfc5912,
    };
    use log::error;
    use sha2::{Digest, Sha256, Sha384};
    use signature::{Keypair, Verifier};
    use std::{cell::RefCell, fmt, io::Write, marker::PhantomData};
    use x509_cert::spki::{
        self, AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, EncodePublicKey,
        SignatureBitStringEncoding, SubjectPublicKeyInfoRef,
    };

    type SigResult<T> = core::result::Result<T, signature::Error>;

    /// Key to be used to sign certificates
    pub trait KeyType {
        /// Error returned when working with signature
        type Error: Into<signature::Error> + fmt::Debug;
        /// The signature type returned by the signer
        type Signature: SignatureBitStringEncoding
            + for<'s> TryFrom<&'s [u8], Error = Self::Error>
            + fmt::Debug;
        /// The public key used to verify signature
        type VerifyingKey: EncodePublicKey
            + DynSignatureAlgorithmIdentifier
            + Clone
            + From<Self::PublicKey>
            + Verifier<Self::Signature>;
        /// Public key type used to load the SPKI formatted key
        type PublicKey: for<'a> TryFrom<SubjectPublicKeyInfoRef<'a>, Error = spki::Error>;

        /// The algorithm used when talking with the yubikey
        const ALGORITHM: AlgorithmId;

        /// Prepare buffer before submitting it for signature
        fn prepare(input: &[u8]) -> SigResult<Vec<u8>>;
        /// Read back the signature from the device
        fn read_signature(input: &[u8]) -> SigResult<Self::Signature>;
    }

    /// Ed25519 keys (YubiKey firmware 5.7 or newer).
    ///
    /// **Experimental:** signing the certificate body directly, as RFC 8410
    /// requires, has not yet been confirmed against a physical YubiKey.
    impl KeyType for ed25519_dalek::SigningKey {
        const ALGORITHM: AlgorithmId = AlgorithmId::Ed25519;
        type Error = ed25519_dalek::SignatureError;
        type Signature = ed25519_dalek::Signature;
        type VerifyingKey = ed25519_dalek::VerifyingKey;
        type PublicKey = ed25519_dalek::VerifyingKey;

        /// Ed25519 (PureEdDSA, RFC 8032) signs the message itself: the
        /// device does the hashing. Sending a digest here would produce a
        /// signature over that digest, which no standard verifier accepts
        /// for the original message (RFC 8410 for X.509).
        fn prepare(input: &[u8]) -> SigResult<Vec<u8>> {
            Ok(input.to_vec())
        }

        fn read_signature(input: &[u8]) -> SigResult<Self::Signature> {
            Self::Signature::try_from(input)
        }
    }

    impl KeyType for p256::NistP256 {
        const ALGORITHM: AlgorithmId = AlgorithmId::EccP256;
        type Error = ecdsa::Error;
        type Signature = p256::ecdsa::DerSignature;
        type VerifyingKey = p256::ecdsa::VerifyingKey;
        type PublicKey = p256::ecdsa::VerifyingKey;

        fn prepare(input: &[u8]) -> SigResult<Vec<u8>> {
            Ok(Sha256::digest(input).to_vec())
        }

        fn read_signature(input: &[u8]) -> SigResult<Self::Signature> {
            Self::Signature::from_bytes(input)
        }
    }

    impl KeyType for p384::NistP384 {
        const ALGORITHM: AlgorithmId = AlgorithmId::EccP384;
        type Error = ecdsa::Error;
        type Signature = p384::ecdsa::DerSignature;
        type VerifyingKey = p384::ecdsa::VerifyingKey;
        type PublicKey = p384::ecdsa::VerifyingKey;

        fn prepare(input: &[u8]) -> SigResult<Vec<u8>> {
            Ok(Sha384::digest(input).to_vec())
        }

        fn read_signature(input: &[u8]) -> SigResult<Self::Signature> {
            Self::Signature::from_bytes(input)
        }
    }

    /// Trait used to handle subtypes of RSA keys
    pub trait RsaLength {
        /// The length of the RSA key in bits
        const BIT_LENGTH: usize;
        /// The algorithm to use when talking with the Yubikey.
        const ALGORITHM: AlgorithmId;
    }

    /// RSA 2048 bits key
    pub struct Rsa2048;

    impl RsaLength for Rsa2048 {
        const BIT_LENGTH: usize = 2048;
        const ALGORITHM: AlgorithmId = AlgorithmId::Rsa2048;
    }

    /// RSA 3072 bits key
    pub struct Rsa3072;

    impl RsaLength for Rsa3072 {
        const BIT_LENGTH: usize = 3072;
        const ALGORITHM: AlgorithmId = AlgorithmId::Rsa3072;
    }

    /// RSA 4096 bits key
    pub struct Rsa4096;

    impl RsaLength for Rsa4096 {
        const BIT_LENGTH: usize = 4096;
        const ALGORITHM: AlgorithmId = AlgorithmId::Rsa4096;
    }

    /// RSA keys used to sign certificates
    pub struct YubiRsa<N: RsaLength> {
        _len: PhantomData<N>,
    }

    impl<N: RsaLength> KeyType for YubiRsa<N> {
        type Error = signature::Error;
        type Signature = rsa::pkcs1v15::Signature;
        type VerifyingKey = rsa::pkcs1v15::VerifyingKey<Sha256>;
        type PublicKey = rsa::PublicKey;
        const ALGORITHM: AlgorithmId = N::ALGORITHM;

        fn prepare(input: &[u8]) -> SigResult<Vec<u8>> {
            let hashed = Sha256::digest(input).to_vec();

            OctetString::new(hashed)
                .map_err(|e| e.into())
                .and_then(Self::emsa_pkcs1_1_5)
                .map_err(signature::Error::from_source)
        }

        fn read_signature(input: &[u8]) -> SigResult<Self::Signature> {
            Self::Signature::try_from(input)
        }
    }

    impl<N: RsaLength> YubiRsa<N> {
        /// https://www.rfc-editor.org/rfc/rfc8017#section-9.2
        fn emsa_pkcs1_1_5(digest: OctetString) -> Result<Vec<u8>> {
            /// https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.4
            #[derive(Debug, Sequence)]
            struct DigestInfo {
                digest_algorithm: AlgorithmIdentifierOwned,
                digest: OctetString,
            }

            let em_len = N::BIT_LENGTH / 8;

            let null = Any::null();

            let t = DigestInfo {
                digest_algorithm: AlgorithmIdentifierOwned {
                    oid: rfc5912::ID_SHA_256,
                    parameters: Some(null),
                },
                digest,
            };
            let t = t.to_der()?;

            // The padding fills what the three fixed bytes and the digest
            // information leave free, and the standard requires at least
            // eight bytes of it.
            let ps_len = em_len
                .checked_sub(t.len())
                .and_then(|free| free.checked_sub(3))
                .filter(|&ps_len| ps_len >= 8)
                .ok_or(Error::SizeError)?;
            let ps = vec![0xff; ps_len];

            let mut out = Vec::with_capacity(em_len);
            out.write(&[0x00, 0x01]).map_err(|_| Error::MemoryError)?;
            out.write(&ps).map_err(|_| Error::MemoryError)?;
            out.write(&[0x00]).map_err(|_| Error::MemoryError)?;
            out.write(&t).map_err(|_| Error::MemoryError)?;
            Ok(out)
        }
    }

    /// The entrypoint to sign data with the yubikey.
    pub struct Signer<'y, KT: KeyType> {
        yubikey: RefCell<&'y mut YubiKey>,
        key: SlotId,
        public_key: KT::VerifyingKey,
    }

    impl<'y, KT: KeyType> Signer<'y, KT> {
        /// Create new Signer
        pub fn new(
            yubikey: &'y mut YubiKey,
            key: SlotId,
            subject_pki: SubjectPublicKeyInfoRef<'_>,
        ) -> Result<Self> {
            let public_key = KT::PublicKey::try_from(subject_pki).map_err(|_| Error::ParseError)?;
            let public_key = public_key.into();

            Ok(Self {
                yubikey: RefCell::new(yubikey),
                key,
                public_key,
            })
        }
    }

    impl<KT: KeyType> Keypair for Signer<'_, KT> {
        type VerifyingKey = KT::VerifyingKey;
        fn verifying_key(&self) -> <Self as Keypair>::VerifyingKey {
            self.public_key.clone()
        }
    }

    impl<KT: KeyType> DynSignatureAlgorithmIdentifier for Signer<'_, KT> {
        fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
            self.verifying_key().signature_algorithm_identifier()
        }
    }

    /// Checks a signature produced by the device against the public key the
    /// caller said the slot holds.
    ///
    /// The device signs with whatever key is in the slot. If that is not the
    /// key the caller described (wrong slot, wrong key type, a stale public
    /// key), the signature is useless, and a certificate built from it could
    /// never be verified. Catch that here, before the signature is used.
    pub(crate) fn verify_device_signature<KT: KeyType>(
        public_key: &KT::VerifyingKey,
        msg: &[u8],
        signature: &KT::Signature,
    ) -> SigResult<()> {
        public_key.verify(msg, signature).map_err(|_| {
            error!(
                "the signature returned by the device does not verify under the given public \
                 key; the slot may hold a different key"
            );
            signature::Error::from_source(Error::KeyError)
        })
    }

    impl<KT: KeyType> signature::Signer<KT::Signature> for Signer<'_, KT> {
        /// Signs `msg` with the key in the slot.
        ///
        /// The signature is verified against this signer's public key before
        /// it is returned, so a mismatch between that key and the one in the
        /// slot is an error here rather than an unverifiable signature later.
        fn try_sign(&self, msg: &[u8]) -> SigResult<KT::Signature> {
            let data = KT::prepare(msg)?;

            let out = sign_data(
                &mut self.yubikey.borrow_mut(),
                &data,
                KT::ALGORITHM,
                self.key,
            )
            .map_err(signature::Error::from_source)?;
            let out = KT::read_signature(&out)?;

            verify_device_signature::<KT>(&self.public_key, msg, &out)?;

            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CertInfo, certificate_object, compression_marker, parse_certificate_object,
        yubikey_signer::{KeyType, verify_device_signature},
    };
    use crate::{Buffer, Error, consts::CB_OBJ_MAX};

    /// Parses `object` and unwraps the certificate bytes for comparison.
    fn parse(object: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        parse_certificate_object(Buffer::new(object.to_vec()))
            .map(|certificate| certificate.map(|bytes| bytes.to_vec()))
    }

    #[test]
    fn certificate_is_extracted_from_its_object() {
        let object = certificate_object(&DER, CertInfo::Uncompressed).expect("object");
        assert_eq!(parse(&object), Ok(Some(DER.to_vec())));
    }

    #[test]
    fn empty_object_or_empty_certificate_means_no_certificate() {
        assert_eq!(parse(&[]), Ok(None));
        assert_eq!(parse(&[0x70, 0x00, 0x71, 0x01, 0x00, 0xfe, 0x00]), Ok(None));
    }

    /// A slot whose contents cannot be understood is an error, not an empty
    /// slot.
    #[test]
    fn damaged_or_compressed_certificate_is_an_error() {
        // Declares 16 bytes of certificate, provides 2.
        assert_eq!(parse(&[0x70, 0x10, 0xaa, 0xbb]), Err(Error::SizeError));

        let gzip = [0x70, 0x03, 0x1f, 0x8b, 0x08, 0x71, 0x01, 0x01, 0xfe, 0x00];
        assert_eq!(parse(&gzip), Err(Error::NotSupported));
    }

    #[test]
    fn unwrapped_object_is_passed_through() {
        assert_eq!(
            parse(&[0x30, 0x03, 0x02, 0x01, 0x01]),
            Ok(Some(vec![0x30, 0x03, 0x02, 0x01, 0x01]))
        );
    }
    use sha2::{Digest, Sha256, Sha384, Sha512};
    use signature::Signer;

    const DER: [u8; 3] = [0xaa, 0xbb, 0xcc];

    #[test]
    fn uncompressed_certificate_object_layout() {
        assert_eq!(
            certificate_object(&DER, CertInfo::Uncompressed),
            Ok(vec![
                0x70, 0x03, 0xaa, 0xbb, 0xcc, 0x71, 0x01, 0x00, 0xfe, 0x00
            ])
        );
    }

    /// Storing plain bytes under a "compressed" label is refused.
    #[test]
    fn gzip_is_refused_on_write() {
        assert_eq!(
            certificate_object(&DER, CertInfo::Gzip),
            Err(Error::NotSupported)
        );
    }

    #[test]
    fn oversized_certificate_is_refused() {
        assert_eq!(
            certificate_object(&vec![0; CB_OBJ_MAX], CertInfo::Uncompressed),
            Err(Error::SizeError)
        );
    }

    #[test]
    fn compression_marker_is_read_from_the_object() {
        let written = certificate_object(&DER, CertInfo::Uncompressed).expect("object");
        assert_eq!(compression_marker(&written), CertInfo::Uncompressed);

        // As another tool would store a gzip-compressed certificate.
        let gzip = [0x70, 0x03, 0x1f, 0x8b, 0x08, 0x71, 0x01, 0x01, 0xfe, 0x00];
        assert_eq!(compression_marker(&gzip), CertInfo::Gzip);
    }

    #[test]
    fn missing_or_damaged_marker_counts_as_uncompressed() {
        // Certificate only.
        assert_eq!(
            compression_marker(&[0x70, 0x03, 0xaa, 0xbb, 0xcc]),
            CertInfo::Uncompressed
        );
        // Marker with no value, an unknown value, and a truncated trailer.
        for trailer in [&[0x71, 0x00][..], &[0x71, 0x01, 0x7f], &[0x71]] {
            let mut object = vec![0x70, 0x03, 0xaa, 0xbb, 0xcc];
            object.extend_from_slice(trailer);
            assert_eq!(compression_marker(&object), CertInfo::Uncompressed);
        }
    }

    const MESSAGE: &[u8] = b"to-be-signed certificate bytes";

    type Ed25519 = ed25519_dalek::SigningKey;
    type P256 = p256::NistP256;

    fn ed25519_key(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    fn p256_key(seed: u8) -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[seed; 32]).expect("valid scalar")
    }

    #[test]
    fn signature_from_the_matching_key_is_accepted() {
        let key = ed25519_key(7);
        let signature = key.sign(MESSAGE);
        assert!(
            verify_device_signature::<Ed25519>(&key.verifying_key(), MESSAGE, &signature).is_ok()
        );

        let key = p256_key(7);
        let signature: p256::ecdsa::DerSignature = key.sign(MESSAGE);
        assert!(verify_device_signature::<P256>(key.verifying_key(), MESSAGE, &signature).is_ok());
    }

    /// The slot holds a different key from the public key the caller gave.
    #[test]
    fn signature_from_another_key_is_rejected() {
        let signature = ed25519_key(7).sign(MESSAGE);
        let other = ed25519_key(8).verifying_key();
        assert!(verify_device_signature::<Ed25519>(&other, MESSAGE, &signature).is_err());

        let signature: p256::ecdsa::DerSignature = p256_key(7).sign(MESSAGE);
        let other = p256_key(8);
        assert!(
            verify_device_signature::<P256>(other.verifying_key(), MESSAGE, &signature).is_err()
        );
    }

    /// The earlier Ed25519 bug: a signature over SHA-512 of the message
    /// instead of the message itself.
    #[test]
    fn ed25519_signature_over_a_digest_is_rejected() {
        let key = ed25519_key(7);
        let over_digest = key.sign(&Sha512::digest(MESSAGE));

        assert!(
            verify_device_signature::<Ed25519>(&key.verifying_key(), MESSAGE, &over_digest)
                .is_err()
        );
    }

    #[test]
    fn ed25519_signs_the_message_itself() {
        let prepared = <ed25519_dalek::SigningKey as KeyType>::prepare(MESSAGE).expect("prepare");
        assert_eq!(prepared, MESSAGE);
    }

    /// RSA signs a PKCS#1 v1.5 encoded block the size of the modulus:
    /// 00 01, padding of ff, 00, then the SHA-256 digest information.
    #[test]
    fn rsa_signs_a_pkcs1_encoded_digest() {
        use super::yubikey_signer::{Rsa2048, Rsa4096, YubiRsa};

        // DER prefix of a SHA-256 `DigestInfo`, before the 32-byte digest.
        const SHA256_PREFIX: [u8; 19] = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];

        let mut digest_info = SHA256_PREFIX.to_vec();
        digest_info.extend_from_slice(&Sha256::digest(MESSAGE));

        for (block, len) in [
            (<YubiRsa<Rsa2048> as KeyType>::prepare(MESSAGE), 256),
            (<YubiRsa<Rsa4096> as KeyType>::prepare(MESSAGE), 512),
        ] {
            let block = block.expect("prepare");
            let padding = len - 3 - digest_info.len();

            assert_eq!(block.len(), len);
            assert_eq!(&block[..2], &[0x00, 0x01]);
            assert!(block[2..2 + padding].iter().all(|&byte| byte == 0xff));
            assert_eq!(block[2 + padding], 0x00);
            assert_eq!(&block[3 + padding..], &digest_info[..]);
        }
    }

    #[test]
    fn ecdsa_signs_a_digest() {
        let p256 = <p256::NistP256 as KeyType>::prepare(MESSAGE).expect("prepare");
        assert_eq!(p256, Sha256::digest(MESSAGE).to_vec());

        let p384 = <p384::NistP384 as KeyType>::prepare(MESSAGE).expect("prepare");
        assert_eq!(p384, Sha384::digest(MESSAGE).to_vec());
    }
}
