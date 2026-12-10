//! Randomized robustness tests: nothing a card sends may cause a panic.
//!
//! Every parser in this crate reads bytes that come from a device. These tests
//! feed them random bytes and damaged copies of valid data, and check that
//! each one returns (a value or an error) instead of panicking, and that what
//! it returns is consistent. The last test goes further and puts a card that
//! answers every command with random data behind the public API.
//!
//! The generator is a fixed-seed PRNG, so every run tries the same inputs and
//! a failure is reproducible. This is not coverage-guided fuzzing; it runs on
//! the stable toolchain as part of `cargo test`.

use crate::{
    Buffer, Certificate, Config, MgmKey, PinPolicy, TouchPolicy, YubiKey,
    apdu::{Response, StatusWords},
    certificate::{CertInfo, certificate_object, compression_marker, parse_certificate_object},
    consts::CB_BUF_MAX,
    metadata::{AdminData, ProtectedData},
    piv::{self, AlgorithmId, ExistingKey, SLOTS, SlotMetadata, read_public_key},
    serialization::{Tlv, decode_length},
    transaction::{authenticate_request, replay::Replay},
};

/// A certificate to damage.
const BOB_DER: &[u8] = include_bytes!("../tests/assets/Bob.der");

/// PIN metadata: algorithm, "is default", attempts.
const PIN_METADATA: &[u8] = &[0x01, 0x01, 0xff, 0x05, 0x01, 0x01, 0x06, 0x02, 0x03, 0x03];

/// Key slot metadata without a public key: P-256, policies, origin.
const KEY_METADATA: &[u8] = &[0x01, 0x01, 0x11, 0x02, 0x02, 0x02, 0x01, 0x03, 0x01, 0x01];

/// Protected metadata object: a flags item and a 24-byte key item.
const PROTECTED_OBJECT: &[u8] = &[
    0x88, 0x1d, 0x81, 0x01, 0x01, 0x89, 0x18, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
];

/// Admin metadata object: flags, salt-sized item, timestamp.
const ADMIN_OBJECT: &[u8] = &[
    0x80, 0x09, 0x81, 0x01, 0x02, 0x83, 0x04, 0x00, 0x5e, 0x0d, 0x6b,
];

/// Public key as `GENERATE` returns it for an Ed25519 key.
const ED25519_PUBLIC: &[u8] = &[
    0x7f, 0x49, 0x22, 0x86, 0x20, 0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a,
    0xa7, 0x4d, 0x1b, 0x7e, 0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55,
    0xf1, 0x2a, 0xf4, 0x66, 0x0c,
];

/// Deterministic pseudo-random generator (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `0..bound`.
    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.below(max_len + 1);
        (0..len).map(|_| self.byte()).collect()
    }

    fn pick<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }

    /// A damaged copy of `seed`: a few bytes changed, removed, inserted or cut
    /// off. Inserted bytes favor the values that matter to length parsing.
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut data = seed.to_vec();

        for _ in 0..=self.below(4) {
            match self.below(6) {
                0 if !data.is_empty() => {
                    let i = self.below(data.len());
                    data[i] = self.byte();
                }
                1 if !data.is_empty() => {
                    let i = self.below(data.len());
                    data[i] ^= 1 << self.below(8);
                }
                2 => {
                    let len = self.below(data.len() + 1);
                    data.truncate(len);
                }
                3 => {
                    let extra = self.bytes(8);
                    data.extend_from_slice(&extra);
                }
                4 if !data.is_empty() => {
                    let i = self.below(data.len());
                    data.remove(i);
                }
                _ => {
                    let i = self.below(data.len() + 1);
                    let byte = self.pick(&[0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0x83, 0xff]);
                    data.insert(i, byte);
                }
            }
        }

        data
    }

    /// Random bytes, or a damaged copy of one of `seeds`.
    fn input(&mut self, seeds: &[&[u8]]) -> Vec<u8> {
        match self.below(5) {
            0 => self.bytes(40),
            1 => self.bytes(700),
            _ => {
                let seed = self.pick(seeds);
                self.mutate(seed)
            }
        }
    }
}

/// Prints the input being tried if the test panics while it is alive.
struct Case<'a>(&'a str, &'a [u8]);

impl Drop for Case<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "robustness test `{}` failed on input: {:02x?}",
                self.0, self.1
            );
        }
    }
}

const ALGORITHMS: [AlgorithmId; 7] = [
    AlgorithmId::Rsa2048,
    AlgorithmId::Rsa3072,
    AlgorithmId::Rsa4096,
    AlgorithmId::EccP256,
    AlgorithmId::EccP384,
    AlgorithmId::Ed25519,
    AlgorithmId::X25519,
];

#[test]
fn tlv_parsing_never_panics() {
    let mut rng = Rng(1);
    let seeds: &[&[u8]] = &[PROTECTED_OBJECT, ADMIN_OBJECT, PIN_METADATA, ED25519_PUBLIC];

    for _ in 0..30_000 {
        let data = rng.input(seeds);
        let _case = Case("tlv_parsing", &data);

        // Walk the buffer as a sequence of TLVs. Each step must make progress
        // and stay inside the buffer.
        let mut rest = &data[..];
        while let Ok((next, tlv)) = Tlv::parse(rest) {
            assert!(tlv.value.len() + next.len() < rest.len());
            rest = next;
        }

        // A decoded length field lies inside the buffer it was read from.
        if let Some((_length, size)) = decode_length(&data) {
            assert!((1..=3).contains(&size) && size <= data.len());
        }

        let tag = rng.byte();
        if let Ok(value) = Tlv::parse_single(Buffer::new(data.clone()), tag) {
            assert_eq!(data.first(), Some(&tag));
            assert!(value.len() < data.len());
        }
    }
}

#[test]
fn tlv_written_by_this_crate_parses_back() {
    let mut rng = Rng(2);

    for _ in 0..10_000 {
        let tag = rng.byte();
        let value = rng.bytes(400);
        let mut buffer = vec![0u8; rng.below(420)];
        let _case = Case("tlv_round_trip", &value);

        // A buffer that is too small is an error, never a partial write that
        // parses as something else.
        if let Ok(written) = Tlv::write(&mut buffer, tag, &value) {
            let (rest, tlv) = Tlv::parse(&buffer[..written]).expect("own output parses");
            assert!(rest.is_empty());
            assert_eq!(tlv.tag, tag);
            assert_eq!(tlv.value, &value[..]);
        }
    }
}

#[test]
fn metadata_never_panics_and_edits_stay_consistent() {
    let mut rng = Rng(3);
    let seeds: &[&[u8]] = &[PROTECTED_OBJECT, ADMIN_OBJECT];

    for _ in 0..10_000 {
        let object = rng.input(seeds);
        let _case = Case("metadata", &object);

        let admin = AdminData::from_object(Buffer::new(object.clone()));
        let protected = ProtectedData::from_object(Buffer::new(object.clone()));

        // Whatever parsed, deriving a configuration from it must not panic.
        if let Ok(admin) = &admin {
            let _ = Config::from_metadata(admin, protected.as_ref().ok());
        }

        let Ok(mut protected) = protected else {
            continue;
        };

        for _ in 0..4 {
            let tag = rng.pick(&[0x81, 0x82, 0x83, 0x88, 0x89, 0x00, 0xff]);
            let item = if rng.below(10) == 0 {
                rng.bytes(3200)
            } else {
                rng.bytes(40)
            };

            // After a successful edit the item reads back as written, or is
            // gone if it was removed.
            if protected.set_item(tag, &item).is_ok() {
                if item.is_empty() {
                    assert!(protected.get_item(tag).is_err());
                } else {
                    assert_eq!(protected.get_item(tag), Ok(&item[..]));
                }
            }
        }
    }
}

#[test]
fn slot_metadata_never_panics() {
    let mut rng = Rng(4);
    let seeds: &[&[u8]] = &[PIN_METADATA, KEY_METADATA];

    for _ in 0..30_000 {
        let data = rng.input(seeds);
        let _case = Case("slot_metadata", &data);

        if let Ok(metadata) = SlotMetadata::try_from(Buffer::new(data.clone())) {
            let _ = metadata.remaining_retries();
        }
    }
}

#[test]
fn public_key_parsing_never_panics() {
    let mut rng = Rng(5);

    // A well-formed P-256 key as `GENERATE` returns it (the curve's base point).
    let mut p256 = vec![0x7f, 0x49, 0x43, 0x86, 0x41, 0x04];
    p256.extend_from_slice(&[
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c,
        0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
        0x37, 0xbf, 0x51, 0xf5,
    ]);

    // An RSA-2048-shaped key: modulus then exponent.
    let mut rsa = vec![0x7f, 0x49, 0x82, 0x01, 0x09, 0x81, 0x82, 0x01, 0x00];
    rsa.extend_from_slice(&[0xc5; 256]);
    rsa.extend_from_slice(&[0x82, 0x03, 0x01, 0x00, 0x01]);

    let seeds: &[&[u8]] = &[&p256, &rsa, ED25519_PUBLIC];

    for _ in 0..6_000 {
        let data = rng.input(seeds);
        let _case = Case("public_key", &data);

        for algorithm in ALGORITHMS {
            let _ = read_public_key(algorithm, &data, true);
            let _ = read_public_key(algorithm, &data, false);
        }
    }

    // The well-formed elliptic curve seeds are accepted as they are.
    assert!(read_public_key(AlgorithmId::EccP256, &p256, true).is_ok());
    assert!(read_public_key(AlgorithmId::Ed25519, ED25519_PUBLIC, true).is_ok());
}

#[test]
fn certificate_parsing_never_panics() {
    let mut rng = Rng(6);

    let object = certificate_object(BOB_DER, CertInfo::Uncompressed).expect("fits");
    let seeds: &[&[u8]] = &[&object, BOB_DER];

    for _ in 0..6_000 {
        let data = rng.input(seeds);
        let _case = Case("certificate", &data);

        let _ = compression_marker(&data);

        if let Ok(Some(certificate)) = parse_certificate_object(Buffer::new(data.clone())) {
            assert!(!certificate.is_empty());
            let _ = Certificate::from_bytes(certificate);
        }

        if !data.is_empty() {
            let _ = Certificate::from_bytes(data.clone());
        }
    }

    // The undamaged object still yields the certificate it was built from.
    let certificate = parse_certificate_object(Buffer::new(object))
        .expect("well-formed object")
        .expect("holds a certificate");
    assert_eq!(&certificate[..], BOB_DER);
    assert!(Certificate::from_bytes(certificate).is_ok());
}

/// Every possible pair of status bytes maps to a status and back to itself.
#[test]
fn status_words_round_trip_for_every_value() {
    for code in 0..=u16::MAX {
        assert_eq!(StatusWords::from(code).code(), code);
    }
}

#[test]
fn responses_of_any_length_are_split_into_data_and_status() {
    let mut rng = Rng(7);

    for _ in 0..10_000 {
        let raw = rng.bytes(300);
        let _case = Case("response", &raw);

        let response = Response::from(raw.clone());

        if raw.len() < 2 {
            assert_eq!(response.status_words(), StatusWords::None);
            assert_eq!(response.data(), &raw[..]);
        } else {
            assert_eq!(response.data(), &raw[..raw.len() - 2]);
            let code = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]);
            assert_eq!(response.code(), code);
        }
    }
}

#[test]
fn sign_and_key_agreement_requests_are_well_formed_or_refused() {
    let mut rng = Rng(8);

    for _ in 0..10_000 {
        let algorithm = rng.pick(&ALGORITHMS);
        let decipher = rng.below(2) == 0;
        let len = match rng.below(3) {
            0 => rng.pick(&[
                0, 32, 33, 48, 65, 97, 127, 128, 255, 256, 384, 512, 3062, 3063,
            ]),
            1 => rng.below(600),
            _ => rng.below(3200),
        };
        let input: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let _case = Case("authenticate_request", &input);

        let Ok(request) = authenticate_request(&input, algorithm, decipher) else {
            continue;
        };

        assert!(request.len() <= CB_BUF_MAX);

        // 7c { 82 {} , 81|85 { input } } and nothing else.
        let (rest, outer) = Tlv::parse(&request).expect("outer template");
        assert!(rest.is_empty());
        assert_eq!(outer.tag, 0x7c);

        let (rest, response_placeholder) = Tlv::parse(outer.value).expect("response field");
        assert_eq!(response_placeholder.tag, 0x82);
        assert!(response_placeholder.value.is_empty());

        let (rest, data) = Tlv::parse(rest).expect("data field");
        assert!(rest.is_empty());
        assert!(data.tag == 0x81 || data.tag == 0x85);
        assert_eq!(data.value, &input[..]);
    }
}

#[cfg(feature = "untested")]
#[test]
fn untested_parsers_never_panic() {
    use crate::{MsContainer, Version, mgm::DeviceInfo, piv::key_import_data};

    let mut rng = Rng(9);

    // Device information as the management applet returns it.
    let device_info: &[u8] = &[
        0x19, 0x01, 0x02, 0x02, 0x3f, 0x03, 0x02, 0x02, 0x3f, 0x02, 0x04, 0x00, 0xbc, 0x61, 0x4e,
        0x04, 0x01, 0x03, 0x05, 0x03, 0x05, 0x07, 0x02, 0x0a, 0x01, 0x00,
    ];
    let container = [0x41u8; 107];
    let seeds: &[&[u8]] = &[device_info, &container, &[5, 7, 2]];

    // The undamaged seed is accepted.
    assert!(DeviceInfo::parse(device_info).is_ok());

    for _ in 0..20_000 {
        let data = rng.input(seeds);
        let _case = Case("untested_parsers", &data);

        let _ = DeviceInfo::parse(&data);
        let _ = Version::parse(&data);
        let _ = MsContainer::new(&data);

        let algorithm = rng.pick(&ALGORITHMS);
        let second = rng.bytes(300);
        if let Ok(key_data) = key_import_data(
            algorithm,
            &[&data, &second],
            rng.pick(&[
                PinPolicy::Default,
                PinPolicy::Never,
                PinPolicy::Once,
                PinPolicy::Always,
            ]),
            rng.pick(&[
                TouchPolicy::Default,
                TouchPolicy::Never,
                TouchPolicy::Always,
                TouchPolicy::Cached,
            ]),
        ) {
            // Two components, then at most two policies, all well-formed.
            let (rest, _) = Tlv::parse(&key_data).expect("first component");
            let (mut rest, _) = Tlv::parse(rest).expect("second component");
            while !rest.is_empty() {
                let (next, policy) = Tlv::parse(rest).expect("policy");
                assert!(policy.tag == 0xaa || policy.tag == 0xab);
                rest = next;
            }
        }
    }
}

/// A response a hostile or broken card might give: any data, any status,
/// with a bias toward statuses and shapes that reach deeper into the code.
fn random_response(rng: &mut Rng) -> Vec<u8> {
    // Sometimes not even two status bytes.
    if rng.below(40) == 0 {
        return rng.bytes(1);
    }

    let object_seeds: &[&[u8]] = &[
        PROTECTED_OBJECT,
        ADMIN_OBJECT,
        PIN_METADATA,
        KEY_METADATA,
        ED25519_PUBLIC,
        BOB_DER,
    ];

    let mut response = match rng.below(6) {
        0 => Vec::new(),
        1 => rng.bytes(260),
        2 => rng.input(object_seeds),
        // The same, wrapped the way a data object is returned.
        _ => {
            let inner = rng.input(object_seeds);
            let mut wrapped = vec![0x53];
            match inner.len() {
                len @ 0..=0x7f => wrapped.push(len as u8),
                len @ 0x80..=0xff => wrapped.extend_from_slice(&[0x81, len as u8]),
                len => wrapped.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
            }
            wrapped.extend_from_slice(&inner);
            wrapped
        }
    };

    let status: [u8; 2] = match rng.below(10) {
        0..=5 => [0x90, 0x00],
        6 => [0x61, rng.byte()],
        7 => rng.pick(&[
            [0x6a, 0x82],
            [0x6a, 0x88],
            [0x69, 0x82],
            [0x69, 0x83],
            [0x63, 0xc2],
            [0x63, 0xc0],
            [0x6d, 0x00],
            [0x6f, 0x00],
        ]),
        _ => [rng.byte(), rng.byte()],
    };
    response.extend_from_slice(&status);

    response
}

std::thread_local! {
    /// How many operations against the random card succeeded and failed.
    static OUTCOMES: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

/// The operations below only have to return; what they return is not checked,
/// only counted.
fn ignore<T>(result: crate::Result<T>) {
    OUTCOMES.with(|outcomes| {
        let (succeeded, failed) = outcomes.get();
        outcomes.set(match result {
            Ok(_) => (succeeded + 1, failed),
            Err(_) => (succeeded, failed + 1),
        });
    });
}

/// Runs one public operation against `yubikey`, ignoring its result.
fn exercise(operation: usize, yubikey: &mut YubiKey, rng: &mut Rng) {
    let slot = rng.pick(&SLOTS);
    let algorithm = rng.pick(&ALGORITHMS);
    let existing_key = rng.pick(&[ExistingKey::Keep, ExistingKey::Replace]);
    let key = MgmKey::from_bytes(rng.pick(&[[0x42u8; 24], [0x00; 24]]), None).expect("key");

    match operation {
        0 => ignore(yubikey.get_pin_retries()),
        1 => ignore(Certificate::read(yubikey, slot)),
        2 => ignore(piv::metadata(yubikey, slot)),
        3 => ignore(piv::generate(
            yubikey,
            slot,
            algorithm,
            PinPolicy::Default,
            TouchPolicy::Default,
            existing_key,
        )),
        4 => ignore(yubikey.authenticate(&key)),
        5 => ignore(yubikey.config()),
        6 => ignore(yubikey.piv_keys()),
        7 => ignore(MgmKey::get_protected(yubikey)),
        8 => ignore(key.set_protected(yubikey)),
        9 => ignore(key.set_manual(yubikey, rng.below(2) == 0)),
        10 => ignore(yubikey.chuid()),
        11 => ignore(yubikey.cccid()),
        12 => ignore(yubikey.verify_pin(b"123456")),
        13 => {
            let digest = rng.bytes(64);
            ignore(piv::sign_data(yubikey, &digest, algorithm, slot));
        }
        14 => {
            let certificate = Certificate::from_bytes(BOB_DER.to_vec()).expect("certificate");
            ignore(certificate.write(yubikey, slot, CertInfo::Uncompressed));
        }
        #[cfg(feature = "untested")]
        15 => ignore(yubikey.block_puk()),
        #[cfg(feature = "untested")]
        16 => ignore(yubikey.change_pin(b"123456", b"654321")),
        #[cfg(feature = "untested")]
        17 => ignore(yubikey.unblock_pin(b"12345678", b"654321")),
        #[cfg(feature = "untested")]
        18 => ignore(yubikey.fetch_object(rng.next_u64() as u32 & 0x00ff_ffff)),
        #[cfg(feature = "untested")]
        19 => ignore(piv::attest(yubikey, slot)),
        #[cfg(feature = "untested")]
        20 => {
            let input = rng.bytes(520);
            ignore(piv::rsa_decrypt_raw(yubikey, &input, algorithm, slot));
            ignore(piv::key_agreement(yubikey, &input, algorithm, slot));
        }
        #[cfg(feature = "untested")]
        21 => {
            let scalar = rng.bytes(48);
            ignore(piv::import_ecc_key(
                yubikey,
                slot,
                algorithm,
                &scalar,
                TouchPolicy::Default,
                PinPolicy::Default,
                existing_key,
            ));
        }
        #[cfg(feature = "untested")]
        22 => ignore(yubikey.set_pin_retries(rng.byte(), rng.byte())),
        #[cfg(feature = "untested")]
        23 => ignore(yubikey.set_pin_last_changed()),
        #[cfg(feature = "untested")]
        24 => ignore(yubikey.get_auth_challenge(key.algorithm_id())),
        #[cfg(feature = "untested")]
        25 => ignore(yubikey.deauthenticate()),
        #[cfg(feature = "untested")]
        26 => ignore(crate::MsRoots::read(yubikey)),
        #[cfg(feature = "untested")]
        27 => ignore(crate::MsContainer::read_mscmap(yubikey)),
        #[cfg(feature = "untested")]
        28 => ignore(yubikey.reconnect()),
        _ => (),
    }
}

/// Number of operations `exercise` knows in this build.
const OPERATIONS: usize = if cfg!(feature = "untested") { 29 } else { 15 };

/// The public API in front of a card that answers every command with random
/// data: every call must return, with a value or an error.
#[test]
fn a_card_that_says_anything_never_causes_a_panic() {
    for seed in 0..6_000u64 {
        let mut card_rng = Rng(seed.wrapping_mul(0x1234_5678_9abc_def1) ^ 0xa5a5);
        let card = Replay::new().respond_forever(move |_command| random_response(&mut card_rng));
        let mut yubikey = YubiKey::replaying(&card);

        let mut rng = Rng(seed);
        let seed_bytes = seed.to_be_bytes();
        let _case = Case("random card (seed)", &seed_bytes);

        // A few operations on the same connection, as an application would.
        for _ in 0..3 {
            let operation = rng.below(OPERATIONS);
            exercise(operation, &mut yubikey, &mut rng);
        }
    }

    // The test is only meaningful if the random card gets past the first
    // command often enough to reach the code behind it, and also fails often.
    let (succeeded, failed) = OUTCOMES.with(|outcomes| outcomes.get());
    assert!(succeeded > 500, "only {succeeded} operations succeeded");
    assert!(failed > 500, "only {failed} operations failed");
}

/// The management applet interface, behind the same kind of card.
#[cfg(feature = "untested")]
#[test]
fn a_card_that_says_anything_never_panics_the_manager() {
    use crate::mgm::{Lock, Manager};

    for seed in 0..3_000u64 {
        let mut card_rng = Rng(seed ^ 0x5eed_5eed);
        let card = Replay::new().respond_forever(move |_command| random_response(&mut card_rng));

        let seed_bytes = seed.to_be_bytes();
        let _case = Case("random card, manager (seed)", &seed_bytes);

        let Ok(mut manager) = Manager::new(YubiKey::replaying(&card)) else {
            continue;
        };

        let _ = manager.read_config();
        let _ = manager.enable_piv();
        let _ = manager.enable_yubihsm();
        let _ = manager.disable_nfc();
        let _ = manager.lock_config(None, Some(Lock([0x11; 16])));
        let _ = manager.into_inner();
    }
}
