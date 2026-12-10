//! Tests that run whole command exchanges against a scripted card.
//!
//! Each test lists the exact commands the library must send and the response
//! the "card" gives. A different command, or an extra one, fails the test, so
//! these also pin down what is *not* sent, such as a key write after a check
//! has failed. They cover paths that otherwise need a physical YubiKey.
//!
//! Command bytes are `CLA INS P1 P2 Lc data`; responses end in two status
//! bytes (`9000` is success).

use crate::{
    Certificate, Error, MgmKey, PinPolicy, TouchPolicy, YubiKey,
    apdu::StatusWords,
    piv::{self, AlgorithmId, ExistingKey, SlotId},
    transaction::{
        Connection,
        replay::{OK, Replay, hex},
    },
};
use cipher::{BlockCipherEncrypt, Key, KeyInit};

/// `VERIFY` with no data: the "is PIV still selected?" check that starts
/// every transaction.
const PROBE: &str = "00 20 00 80 00";
/// PIV's answer to it: PIN not verified, 3 attempts left.
const PIN_NOT_VERIFIED: &str = "63c3";

const SELECT_PIV: &str = "00 a4 04 00 05 a0 00 00 03 08";

/// `GET METADATA` for the PIN, and a reply of "default PIN, 3 attempts, 3 left".
const PIN_METADATA: &str = "00 f7 00 80 00";
const PIN_METADATA_REPLY: &str = "01 01 ff 05 01 01 06 02 03 03 9000";

/// `GET METADATA` for the signature slot (9c).
const SLOT_9C_METADATA: &str = "00 f7 00 9c 00";

/// `GENERATE` a P-256 key in slot 9c with default policies.
const GENERATE_P256_IN_9C: &str = "00 47 00 9c 05 ac 03 80 01 11";

/// The P-256 base point, a valid public key to hand back.
const P256_POINT: &str = "04 6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296 \
                          4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

const GET_PROTECTED_DATA: &str = "00 cb 3f ff 05 5c 03 5f c1 09";
const GET_ADMIN_DATA: &str = "00 cb 3f ff 05 5c 03 5f ff 00";

/// A scripted card that starts with the usual "PIV is selected" check.
fn piv_card() -> Replay {
    Replay::new().expect(PROBE, PIN_NOT_VERIFIED)
}

fn aes192_encrypt(key: &[u8; 24], block: &[u8]) -> Vec<u8> {
    let key = Key::<aes::Aes192>::try_from(&key[..]).expect("24-byte key");
    let mut block = block.to_vec();
    aes::Aes192::new(&key).encrypt_block((&mut block[..]).try_into().expect("16-byte block"));
    block
}

// --- Is PIV still the selected application? ---

#[test]
fn piv_is_left_alone_when_it_answers() {
    let card = piv_card().expect(PIN_METADATA, PIN_METADATA_REPLY);
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(yubikey.get_pin_retries(), Ok(3));
    card.assert_finished();
}

/// Another program selected a different application: its answer to the check
/// is "instruction not supported", so PIV is selected again first.
#[test]
fn piv_is_selected_again_after_another_application_took_over() {
    let card = Replay::new()
        .expect(PROBE, "6d00")
        .expect(SELECT_PIV, OK)
        .expect(PIN_METADATA, PIN_METADATA_REPLY);
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(yubikey.get_pin_retries(), Ok(3));
    card.assert_finished();
}

/// A blocked PIN is still an answer from PIV. Selecting again here would drop
/// management key authentication on every call.
#[test]
fn blocked_pin_does_not_trigger_a_reselect() {
    let card = Replay::new()
        .expect(PROBE, "6983")
        .expect(PIN_METADATA, "01 01 ff 06 02 03 00 9000");
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(yubikey.get_pin_retries(), Ok(0));
    card.assert_finished();
}

// --- PIN ---

#[test]
fn pin_is_padded_and_the_result_reported() {
    let verify_123456 = "00 20 00 80 08 31 32 33 34 35 36 ff ff";

    let card = piv_card().expect(verify_123456, OK);
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(yubikey.verify_pin(b"123456"), Ok(()));
    card.assert_finished();

    let card = piv_card().expect(verify_123456, "63c2");
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(
        yubikey.verify_pin(b"123456"),
        Err(Error::WrongPin { tries: 2 })
    );
    card.assert_finished();
}

/// Nothing at all is sent for a PIN that cannot be valid.
#[test]
fn malformed_pin_never_reaches_the_card() {
    let card = Replay::new();
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(yubikey.verify_pin(b""), Err(Error::SizeError));
    assert_eq!(yubikey.verify_pin(b"12345"), Err(Error::SizeError));
    assert_eq!(yubikey.verify_pin(b"123456789"), Err(Error::SizeError));
    card.assert_finished();
}

// --- Key generation and the existing key ---

/// The slot already holds a key and the caller asked to keep it: the slot is
/// inspected, and no `GENERATE` is sent.
#[test]
fn generate_does_not_touch_an_occupied_slot() {
    // P-256 key, PIN once, touch never, generated on the device.
    let card = piv_card().expect(SLOT_9C_METADATA, "01 01 11 02 02 02 01 03 01 01 9000");
    let mut yubikey = YubiKey::replaying(&card);

    let result = piv::generate(
        &mut yubikey,
        SlotId::Signature,
        AlgorithmId::EccP256,
        PinPolicy::Default,
        TouchPolicy::Default,
        ExistingKey::Keep,
    );

    assert_eq!(
        result.err(),
        Some(Error::SlotOccupied {
            slot: SlotId::Signature
        })
    );
    card.assert_finished();
}

/// "Reference data not found" means the slot is empty, so the key is generated.
#[test]
fn generate_fills_an_empty_slot() {
    let card = piv_card().expect(SLOT_9C_METADATA, "6a88").expect(
        GENERATE_P256_IN_9C,
        &format!("7f 49 43 86 41 {P256_POINT} 9000"),
    );
    let mut yubikey = YubiKey::replaying(&card);

    let public_key = piv::generate(
        &mut yubikey,
        SlotId::Signature,
        AlgorithmId::EccP256,
        PinPolicy::Default,
        TouchPolicy::Default,
        ExistingKey::Keep,
    )
    .expect("key generated");

    assert_eq!(public_key.subject_public_key.raw_bytes(), hex(P256_POINT));
    card.assert_finished();
}

/// Policies other than the default are sent as their own fields after the
/// algorithm; the default ones are left out (see the tests above).
#[test]
fn generate_sends_the_requested_policies() {
    // ac { 80 01 14 (P-384), aa 01 02 (PIN once), ab 01 03 (touch cached) }
    let generate = "00 47 00 9c 0b ac 09 80 01 14 aa 01 02 ab 01 03";

    // The card refuses, which is enough to see what was asked.
    let card = piv_card().expect(generate, "6982");
    let mut yubikey = YubiKey::replaying(&card);

    let result = piv::generate(
        &mut yubikey,
        SlotId::Signature,
        AlgorithmId::EccP384,
        PinPolicy::Once,
        TouchPolicy::Cached,
        ExistingKey::Replace,
    );

    assert_eq!(result.err(), Some(Error::AuthenticationError));
    card.assert_finished();
}

/// If the slot cannot be inspected, no key is generated.
#[test]
fn generate_fails_closed_when_the_slot_cannot_be_inspected() {
    let card = piv_card().expect(SLOT_9C_METADATA, "6f00");
    let mut yubikey = YubiKey::replaying(&card);

    let result = piv::generate(
        &mut yubikey,
        SlotId::Signature,
        AlgorithmId::EccP256,
        PinPolicy::Default,
        TouchPolicy::Default,
        ExistingKey::Keep,
    );

    assert_eq!(result.err(), Some(Error::GenericError));
    card.assert_finished();
}

/// With `Replace` the slot is not inspected at all.
#[test]
fn generate_with_replace_goes_straight_to_the_key() {
    let card = piv_card().expect(
        GENERATE_P256_IN_9C,
        &format!("7f 49 43 86 41 {P256_POINT} 9000"),
    );
    let mut yubikey = YubiKey::replaying(&card);

    let result = piv::generate(
        &mut yubikey,
        SlotId::Signature,
        AlgorithmId::EccP256,
        PinPolicy::Default,
        TouchPolicy::Default,
        ExistingKey::Replace,
    );

    assert!(result.is_ok());
    card.assert_finished();
}

/// A management slot is refused before the card is involved.
#[test]
fn generate_refuses_a_management_slot_without_sending_anything() {
    let card = Replay::new();
    let mut yubikey = YubiKey::replaying(&card);

    let result = piv::generate(
        &mut yubikey,
        SlotId::Management(piv::ManagementSlotId::Pin),
        AlgorithmId::EccP256,
        PinPolicy::Default,
        TouchPolicy::Default,
        ExistingKey::Replace,
    );

    assert_eq!(result.err(), Some(Error::ArgumentError));
    card.assert_finished();
}

// --- PIN-protected management key ---

const KEY: [u8; 24] = [0x42; 24];

fn key_hex() -> String {
    "42 ".repeat(24)
}

/// The PIN is not verified, so the protected data cannot be read. The device
/// key must be left as it is: no `SET MANAGEMENT KEY` follows.
#[test]
fn set_protected_changes_nothing_when_protected_data_is_unreadable() {
    let card = piv_card().expect(GET_PROTECTED_DATA, "6982");
    let mut yubikey = YubiKey::replaying(&card);

    let key = MgmKey::from_bytes(KEY, None).expect("AES-192 key");
    assert_eq!(
        key.set_protected(&mut yubikey),
        Err(Error::AuthenticationError)
    );
    card.assert_finished();
}

/// Read first, then change the key, then store it next to what was already
/// there, then flag it in the admin data.
#[test]
fn set_protected_keeps_existing_protected_items() {
    let key_hex = key_hex();

    let card = piv_card()
        // Existing protected data: one flags item (81 01 01).
        .expect(GET_PROTECTED_DATA, "53 05 88 03 81 01 01 9000")
        // AES-192 (0a), management key slot (9b), 24 bytes.
        .expect(&format!("00 ff ff ff 1b 0a 9b 18 {key_hex}"), OK)
        // The flags item is still there, followed by the key (89).
        .expect(
            &format!("00 db 3f ff 26 5c 03 5f c1 09 53 1f 88 1d 81 01 01 89 18 {key_hex}"),
            OK,
        )
        // No admin data yet: it is created with the "protected key" flag.
        .expect(GET_ADMIN_DATA, "6a82")
        .expect("00 db 3f ff 0c 5c 03 5f ff 00 53 05 80 03 81 01 02", OK);
    let mut yubikey = YubiKey::replaying(&card);

    let key = MgmKey::from_bytes(KEY, None).expect("AES-192 key");
    assert_eq!(key.set_protected(&mut yubikey), Ok(()));
    card.assert_finished();
}

// --- Management key authentication ---

/// Plays the card's side of mutual authentication with `card_key`.
fn authenticating_card(card_key: [u8; 24]) -> Replay {
    let witness = [0x11u8; 16];

    piv_card()
        // The card sends a random value encrypted with its key.
        .expect(
            "00 87 0a 9b 04 7c 02 80 00",
            &format!(
                "7c 12 80 10 {} 9000",
                aes192_encrypt(&card_key, &witness)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
        )
        // We must send it back decrypted, with a challenge of our own, which
        // the card returns encrypted.
        .respond_with(move |command| {
            let mut expected_start = hex("00 87 0a 9b 26 7c 24 80 10");
            expected_start.extend_from_slice(&witness);
            expected_start.extend_from_slice(&[0x81, 0x10]);

            assert_eq!(command.len(), expected_start.len() + 16);
            assert_eq!(&command[..expected_start.len()], &expected_start[..]);

            let challenge = &command[expected_start.len()..];
            let mut response = hex("7c 12 82 10");
            response.extend_from_slice(&aes192_encrypt(&card_key, challenge));
            response.extend_from_slice(&[0x90, 0x00]);
            response
        })
}

#[test]
fn authenticate_succeeds_when_both_sides_hold_the_same_key() {
    let card_key: [u8; 24] = core::array::from_fn(|i| i as u8);

    let card = authenticating_card(card_key);
    let mut yubikey = YubiKey::replaying(&card);

    let key = MgmKey::from_bytes(card_key, None).expect("AES-192 key");
    assert_eq!(yubikey.authenticate(&key), Ok(()));
    card.assert_finished();
}

/// A card that proves itself with a different key is not trusted, even
/// though it accepted our half of the exchange.
#[test]
fn authenticate_rejects_a_card_that_answers_with_another_key() {
    let our_key: [u8; 24] = core::array::from_fn(|i| i as u8);
    let witness = [0x11u8; 16];

    let card = piv_card()
        .expect(
            "00 87 0a 9b 04 7c 02 80 00",
            &format!(
                "7c 12 80 10 {} 9000",
                aes192_encrypt(&our_key, &witness)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
        )
        .respond_with(move |command| {
            let challenge = &command[command.len() - 16..];
            let mut response = hex("7c 12 82 10");
            response.extend_from_slice(&aes192_encrypt(&[0x99; 24], challenge));
            response.extend_from_slice(&[0x90, 0x00]);
            response
        });
    let mut yubikey = YubiKey::replaying(&card);

    let key = MgmKey::from_bytes(our_key, None).expect("AES-192 key");
    assert_eq!(yubikey.authenticate(&key), Err(Error::AuthenticationError));
    card.assert_finished();
}

/// The first reply must be one template holding one witness of one cipher
/// block. Anything else ends the exchange: no second command is sent.
#[test]
fn authenticate_refuses_a_malformed_witness_reply() {
    let witness = "11 ".repeat(16);

    for reply in [
        // Wrong template tag.
        format!("7d 12 80 10 {witness}"),
        // Wrong field tag.
        format!("7c 12 81 10 {witness}"),
        // A second field after the witness.
        format!("7c 14 80 10 {witness} 81 00"),
        // Bytes after the template.
        format!("7c 12 80 10 {witness} 00"),
        // Witness shorter than a cipher block.
        "7c 0a 80 08 11 11 11 11 11 11 11 11".to_string(),
        // Length that runs past the data.
        "7c 12 80 10 11 11".to_string(),
        // Nothing at all.
        String::new(),
    ] {
        let card = piv_card().expect("00 87 0a 9b 04 7c 02 80 00", &format!("{reply} 9000"));
        let mut yubikey = YubiKey::replaying(&card);

        let key = MgmKey::from_bytes(KEY, None).expect("AES-192 key");
        assert_eq!(
            yubikey.authenticate(&key),
            Err(Error::AuthenticationError),
            "reply {reply:?}"
        );
        card.assert_finished();
    }
}

/// The second reply must be one template holding the card's response and
/// nothing else, even if the response bytes themselves would be right.
#[test]
fn authenticate_refuses_a_malformed_final_reply() {
    let card_key: [u8; 24] = core::array::from_fn(|i| i as u8);
    let witness = [0x11u8; 16];

    // How to wrap the (correct) encrypted challenge into a reply.
    type Wrap = fn(&[u8]) -> Vec<u8>;
    let wrappers: [Wrap; 4] = [
        // Wrong field tag.
        |response| [&hex("7c 12 81 10")[..], response].concat(),
        // Extra bytes after the response field.
        |response| [&hex("7c 14 82 10")[..], response, &[0x83, 0x00]].concat(),
        // Bytes after the template.
        |response| [&hex("7c 12 82 10")[..], response, &[0x00]].concat(),
        // Response cut short.
        |response| [&hex("7c 0a 82 08")[..], &response[..8]].concat(),
    ];

    for wrap in wrappers {
        let card = piv_card()
            .expect(
                "00 87 0a 9b 04 7c 02 80 00",
                &format!(
                    "7c 12 80 10 {} 9000",
                    aes192_encrypt(&card_key, &witness)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                ),
            )
            .respond_with(move |command| {
                let challenge = &command[command.len() - 16..];
                let mut reply = wrap(&aes192_encrypt(&card_key, challenge));
                reply.extend_from_slice(&[0x90, 0x00]);
                reply
            });
        let mut yubikey = YubiKey::replaying(&card);

        let key = MgmKey::from_bytes(card_key, None).expect("AES-192 key");
        assert_eq!(yubikey.authenticate(&key), Err(Error::AuthenticationError));
        card.assert_finished();
    }
}

// --- Certificates ---

const GET_9C_CERTIFICATE: &str = "00 cb 3f ff 05 5c 03 5f c1 0a";

#[test]
fn empty_slot_reads_as_not_found() {
    let card = piv_card().expect(GET_9C_CERTIFICATE, "6a82");
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(
        Certificate::read(&mut yubikey, SlotId::Signature).err(),
        Some(Error::NotFound)
    );
    card.assert_finished();
}

/// A failed read is an error of its own, not "no certificate".
#[test]
fn failed_certificate_read_is_not_reported_as_an_empty_slot() {
    let card = piv_card().expect(GET_9C_CERTIFICATE, "6f00");
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(
        Certificate::read(&mut yubikey, SlotId::Signature).err(),
        Some(Error::GenericError)
    );
    card.assert_finished();
}

/// A management slot has no certificate object; nothing is requested.
#[test]
fn certificate_read_from_a_management_slot_sends_no_request() {
    let card = piv_card();
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(
        Certificate::read(&mut yubikey, SlotId::Management(piv::ManagementSlotId::Pin)).err(),
        Some(Error::ArgumentError)
    );
    card.assert_finished();
}

// --- Long commands and long responses ---

/// `PUT DATA` header used for the transfer tests.
const TEMPLATE: [u8; 4] = [0x00, 0xdb, 0x3f, 0xff];

/// The commands `data` has to be split into: pieces of at most 255 bytes,
/// every piece but the last with the "more follows" class (0x10).
fn pieces(data: &[u8]) -> Vec<Vec<u8>> {
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(255).collect()
    };

    chunks
        .iter()
        .enumerate()
        .map(|(i, chunk)| {
            let class = if i + 1 == chunks.len() { 0x00 } else { 0x10 };
            let mut command = vec![class, 0xdb, 0x3f, 0xff, chunk.len() as u8];
            command.extend_from_slice(chunk);
            command
        })
        .collect()
}

fn numbered(len: usize) -> Vec<u8> {
    (0..len).map(|i| i as u8).collect()
}

#[test]
fn long_data_is_sent_in_pieces() {
    // Around every boundary: nothing, one piece exactly, one byte over, ...
    for len in [0, 1, 254, 255, 256, 509, 510, 511, 885] {
        let data = numbered(len);
        let expected = pieces(&data);
        assert_eq!(expected.len(), len.div_ceil(255).max(1));

        let mut card = Replay::new();
        for command in expected {
            card = card.expect_bytes(command, hex(OK));
        }

        let mut connection = Connection::Replay(card.clone());
        let txn = connection.transaction().expect("transaction");
        let response = txn.transfer_data(&TEMPLATE, &data, 255).expect("transfer");

        assert!(response.is_success(), "{len} bytes");
        card.assert_finished();
    }
}

/// When the card refuses a piece, the rest is not sent and the refusal is
/// what the caller gets.
#[test]
fn a_refused_piece_stops_the_transfer() {
    let data = numbered(600);
    let expected = pieces(&data);

    let card = Replay::new()
        .expect_bytes(expected[0].clone(), hex(OK))
        .expect_bytes(expected[1].clone(), hex("6982"));

    let mut connection = Connection::Replay(card.clone());
    let txn = connection.transaction().expect("transaction");
    let response = txn.transfer_data(&TEMPLATE, &data, 255).expect("transfer");

    assert_eq!(response.status_words(), StatusWords::SecurityStatusError);
    card.assert_finished();
}

const GET_RESPONSE: &str = "00 c0 00 00 00";

/// A response too long for one reply arrives in parts, each announcing that
/// more is waiting.
#[test]
fn long_response_is_collected_in_parts() {
    let (first, second, third) = (vec![0xa1; 200], vec![0xb2; 100], vec![0xc3; 5]);

    let card = Replay::new()
        .expect_bytes(pieces(&[]).remove(0), [&first[..], &[0x61, 0x64]].concat())
        .expect_bytes(hex(GET_RESPONSE), [&second[..], &[0x61, 0x05]].concat())
        .expect_bytes(hex(GET_RESPONSE), [&third[..], &[0x90, 0x00]].concat());

    let mut connection = Connection::Replay(card.clone());
    let txn = connection.transaction().expect("transaction");
    let response = txn.transfer_data(&TEMPLATE, &[], 400).expect("transfer");

    assert!(response.is_success());
    assert_eq!(response.data(), [first, second, third].concat());
    card.assert_finished();
}

/// The caller sets how much it is prepared to receive; one byte more is an
/// error, whether it comes in the first reply or a later part.
#[test]
fn response_larger_than_its_limit_is_refused() {
    let card = Replay::new().expect_bytes(
        pieces(&[]).remove(0),
        [&[0u8; 11][..], &[0x90, 0x00]].concat(),
    );
    let mut connection = Connection::Replay(card.clone());
    let txn = connection.transaction().expect("transaction");
    assert_eq!(
        txn.transfer_data(&TEMPLATE, &[], 10).err(),
        Some(Error::SizeError)
    );
    card.assert_finished();

    let card = Replay::new()
        .expect_bytes(
            pieces(&[]).remove(0),
            [&[0u8; 10][..], &[0x61, 0x01]].concat(),
        )
        .expect_bytes(hex(GET_RESPONSE), hex("00 9000"));
    let mut connection = Connection::Replay(card.clone());
    let txn = connection.transaction().expect("transaction");
    assert_eq!(
        txn.transfer_data(&TEMPLATE, &[], 10).err(),
        Some(Error::SizeError)
    );
    card.assert_finished();

    // Exactly the limit is fine.
    let card = Replay::new().expect_bytes(
        pieces(&[]).remove(0),
        [&[0u8; 10][..], &[0x90, 0x00]].concat(),
    );
    let mut connection = Connection::Replay(card.clone());
    let txn = connection.transaction().expect("transaction");
    assert!(txn.transfer_data(&TEMPLATE, &[], 10).is_ok());
}

/// A card that keeps announcing more data but sends none must not keep the
/// loop going.
#[test]
fn promised_data_that_never_comes_is_an_error() {
    let card = Replay::new()
        .expect_bytes(pieces(&[]).remove(0), hex("aa 6110"))
        .expect_bytes(hex(GET_RESPONSE), hex("6110"));

    let mut connection = Connection::Replay(card.clone());
    let txn = connection.transaction().expect("transaction");

    assert_eq!(
        txn.transfer_data(&TEMPLATE, &[], 400).err(),
        Some(Error::GenericError)
    );
    card.assert_finished();
}

/// Reading an `msroots` file fetches one object at a time and stops at the
/// chunk marked "end": the four other objects are not requested.
#[cfg(feature = "untested")]
#[test]
fn msroots_read_stops_at_the_end_chunk() {
    let card = piv_card().expect("00 cb 3f ff 05 5c 03 5f ff 11", "53 05 82 03 aa bb cc 9000");
    let mut yubikey = YubiKey::replaying(&card);

    let file = crate::MsRoots::read(&mut yubikey)
        .expect("read")
        .expect("a file is stored");

    assert_eq!(file.as_ref(), [0xaa, 0xbb, 0xcc]);
    card.assert_finished();
}

// --- Signing ---

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The data field of a sign command: `7c { 82 {}, 81 { data } }`.
fn data_to_sign(command: &[u8]) -> Vec<u8> {
    use crate::serialization::Tlv;

    let (rest, template) = Tlv::parse(&command[5..]).expect("template");
    assert!(rest.is_empty());
    assert_eq!(template.tag, 0x7c);

    let (rest, placeholder) = Tlv::parse(template.value).expect("response placeholder");
    assert_eq!((placeholder.tag, placeholder.value.len()), (0x82, 0));

    let (rest, data) = Tlv::parse(rest).expect("data");
    assert!(rest.is_empty());
    assert_eq!(data.tag, 0x81);

    data.value.to_vec()
}

/// A signature as the card returns it: `7c { 82 { signature } }`, then 9000.
fn signature_reply(signature: &[u8]) -> Vec<u8> {
    use crate::serialization::Tlv;

    let mut inner = vec![0u8; signature.len() + 4];
    let inner_len = Tlv::write(&mut inner, 0x82, signature).expect("fits");

    let mut reply = vec![0u8; inner_len + 4];
    let reply_len = Tlv::write(&mut reply, 0x7c, &inner[..inner_len]).expect("fits");
    reply.truncate(reply_len);
    reply.extend_from_slice(&[0x90, 0x00]);
    reply
}

/// Signing sends the digest and nothing before it: no "is PIV selected?"
/// check, which would break a key that needs the PIN right before each use.
#[test]
fn sign_sends_only_the_sign_command() {
    let digest = [0xd1u8; 32];
    let signature = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];

    let card = Replay::new().expect_bytes(
        hex(&format!(
            "00 87 11 9c 26 7c 24 82 00 81 20 {}",
            to_hex(&digest)
        )),
        signature_reply(&signature),
    );
    let mut yubikey = YubiKey::replaying(&card);

    let result = piv::sign_data(
        &mut yubikey,
        &digest,
        AlgorithmId::EccP256,
        SlotId::Signature,
    );

    assert_eq!(result.map(|sig| sig.to_vec()), Ok(signature.to_vec()));
    card.assert_finished();
}

#[test]
fn sign_reports_refusal_and_malformed_replies() {
    let digest = [0xd1u8; 32];
    let command = format!("00 87 11 9c 26 7c 24 82 00 81 20 {}", to_hex(&digest));

    for (reply, error) in [
        // PIN not verified.
        ("6982", Error::AuthenticationError),
        ("6a80", Error::GenericError),
        // Not a template, and a template without a signature field.
        ("7d 04 82 02 01 02 9000", Error::ParseError),
        ("7c 04 81 02 01 02 9000", Error::ParseError),
        // A length that runs past the data.
        ("7c 09 82 02 01 9000", Error::SizeError),
    ] {
        let card = Replay::new().expect(&command, reply);
        let mut yubikey = YubiKey::replaying(&card);

        let result = piv::sign_data(
            &mut yubikey,
            &digest,
            AlgorithmId::EccP256,
            SlotId::Signature,
        );

        assert_eq!(result.err(), Some(error), "reply {reply}");
        card.assert_finished();
    }
}

/// A card that signs with a software P-256 key, as a YubiKey would with the
/// key in the slot.
fn p256_card(key: &p256::ecdsa::SigningKey) -> Replay {
    use signature::hazmat::PrehashSigner;

    let key = key.clone();
    Replay::new().respond_with(move |command| {
        assert_eq!(&command[..4], &[0x00, 0x87, 0x11, 0x9c]);

        let digest = data_to_sign(command);
        assert_eq!(digest.len(), 32, "P-256 signs a SHA-256 digest");

        let signature: p256::ecdsa::Signature = key.sign_prehash(&digest).expect("sign");
        signature_reply(signature.to_der().as_bytes())
    })
}

fn p256_public_key(key: &p256::ecdsa::SigningKey) -> x509_cert::spki::SubjectPublicKeyInfoOwned {
    use p256::pkcs8::EncodePublicKey;
    use x509_cert::der::Decode;

    let der = key.verifying_key().to_public_key_der().expect("encode");
    x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(der.as_bytes()).expect("decode")
}

/// The signer hashes the message, has the card sign the digest, and checks
/// the result against the public key it was given.
#[test]
fn signer_returns_a_signature_that_verifies() {
    use crate::certificate::yubikey_signer::Signer;
    use signature::{Signer as _, Verifier};
    use x509_cert::der::referenced::OwnedToRef;

    let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).expect("key");
    let public_key = p256_public_key(&key);

    let card = p256_card(&key);
    let mut yubikey = YubiKey::replaying(&card);

    let signer =
        Signer::<p256::NistP256>::new(&mut yubikey, SlotId::Signature, public_key.owned_to_ref())
            .expect("signer");

    let message = b"message to sign";
    let signature = signer.try_sign(message).expect("signature");

    assert!(key.verifying_key().verify(message, &signature).is_ok());
    card.assert_finished();
}

/// The slot holds a different key from the public key the caller described:
/// the signature is refused instead of being handed back.
#[test]
fn signer_refuses_a_signature_from_another_key() {
    use crate::certificate::yubikey_signer::Signer;
    use signature::Signer as _;
    use x509_cert::der::referenced::OwnedToRef;

    let key_in_slot = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).expect("key");
    let described = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).expect("key");
    let public_key = p256_public_key(&described);

    let card = p256_card(&key_in_slot);
    let mut yubikey = YubiKey::replaying(&card);

    let signer =
        Signer::<p256::NistP256>::new(&mut yubikey, SlotId::Signature, public_key.owned_to_ref())
            .expect("signer");

    assert!(signer.try_sign(b"message to sign").is_err());
    card.assert_finished();
}

/// A self-signed Ed25519 certificate, start to finish: the card is handed
/// the certificate body itself (not a hash of it), and the result is a
/// certificate whose signature verifies the standard way.
#[test]
fn self_signed_ed25519_certificate_is_standard() {
    use ed25519_dalek::{Signer as _, pkcs8::EncodePublicKey};
    use std::{cell::RefCell, rc::Rc, str::FromStr, time::Duration};
    use x509_cert::{
        der::{Decode, Encode},
        name::Name,
        serial_number::SerialNumber,
        spki::SubjectPublicKeyInfoOwned,
        time::Validity,
    };

    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let public_key = SubjectPublicKeyInfoOwned::from_der(
        key.verifying_key()
            .to_public_key_der()
            .expect("encode")
            .as_bytes(),
    )
    .expect("decode");

    // What the card was asked to sign, and what was written to the slot.
    let signed = Rc::new(RefCell::new(Vec::new()));
    let written = Rc::new(RefCell::new(Vec::new()));

    let card = {
        let (key, signed, written) = (key.clone(), signed.clone(), written.clone());

        Replay::new()
            // Ed25519 (e0) in slot 9c.
            .respond_with(move |command| {
                assert_eq!(&command[..4], &[0x00, 0x87, 0xe0, 0x9c]);

                let message = data_to_sign(command);
                *signed.borrow_mut() = message.clone();
                signature_reply(&key.sign(&message).to_bytes())
            })
            // Then the certificate is stored: the usual check, and PUT DATA.
            .expect(PROBE, PIN_NOT_VERIFIED)
            .respond_forever(move |command| {
                assert_eq!(command[1], 0xdb, "only PUT DATA is expected here");
                written.borrow_mut().extend_from_slice(&command[5..]);
                hex(OK)
            })
    };
    let mut yubikey = YubiKey::replaying(&card);

    let certificate = Certificate::generate_self_signed::<_, ed25519_dalek::SigningKey>(
        &mut yubikey,
        SlotId::Signature,
        SerialNumber::new(&[0x01, 0x02, 0x03]).expect("serial"),
        Validity::from_now(Duration::from_secs(3600)).expect("validity"),
        Name::from_str("CN=scripted").expect("name"),
        public_key,
        |_builder| Ok(()),
    )
    .expect("certificate");

    // The card signed the certificate body as it is.
    let body = certificate
        .cert
        .tbs_certificate()
        .to_der()
        .expect("encode body");
    assert_eq!(*signed.borrow(), body);

    // So the signature verifies the way any X.509 implementation checks it.
    let signature = ed25519_dalek::Signature::from_slice(certificate.cert.signature().raw_bytes())
        .expect("signature");
    assert!(key.verifying_key().verify_strict(&body, &signature).is_ok());

    // And the certificate that was stored in the slot is that certificate.
    let stored = written.borrow();
    let der = certificate.cert.to_der().expect("encode certificate");
    assert!(stored.windows(der.len()).any(|window| window == der));
}

// --- Listing keys ---

/// A card with one certificate, in slot 9a, and nothing anywhere else.
fn card_with_one_certificate(
    certificate_object: Vec<u8>,
) -> (Replay, std::rc::Rc<std::cell::Cell<usize>>) {
    let requests = std::rc::Rc::new(std::cell::Cell::new(0));
    let counter = requests.clone();

    let card = piv_card().respond_forever(move |command| {
        assert_eq!(&command[..7], &hex("00 cb 3f ff 05 5c 03")[..]);
        counter.set(counter.get() + 1);

        // 5f c1 05 is the certificate object of slot 9a.
        if command[7..] == [0x5f, 0xc1, 0x05] {
            let mut reply = certificate_object.clone();
            reply.extend_from_slice(&[0x90, 0x00]);
            reply
        } else {
            hex("6a82")
        }
    });

    (card, requests)
}

const BOB_DER: &[u8] = include_bytes!("../tests/assets/Bob.der");

/// The contents of a certificate data object, wrapped as `GET DATA` returns it.
fn stored_certificate(der: &[u8]) -> Vec<u8> {
    use crate::{
        certificate::{CertInfo, certificate_object},
        serialization::Tlv,
    };

    let object = certificate_object(der, CertInfo::Uncompressed).expect("object");
    let mut reply = vec![0u8; object.len() + 4];
    let len = Tlv::write(&mut reply, 0x53, &object).expect("fits");
    reply.truncate(len);
    reply
}

#[test]
fn key_list_asks_every_slot_and_returns_what_it_finds() {
    let (card, requests) = card_with_one_certificate(stored_certificate(BOB_DER));
    let mut yubikey = YubiKey::replaying(&card);

    let keys = yubikey.piv_keys().expect("list");

    assert_eq!(requests.get(), piv::SLOTS.len());
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].slot(), SlotId::Authentication);
    assert!(!keys[0].certificate().subject().is_empty());
}

/// One slot holding something that is not a certificate fails the listing,
/// rather than producing a list with that slot left out.
#[test]
fn key_list_fails_on_a_slot_it_cannot_understand() {
    let (card, _requests) =
        card_with_one_certificate(stored_certificate(&[0xde, 0xad, 0xbe, 0xef]));
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(yubikey.piv_keys().err(), Some(Error::InvalidObject));
}

/// Writing a certificate sends the whole object in pieces.
#[test]
fn certificate_is_written_in_pieces() {
    // Object ID of slot 9c, then the stored certificate.
    let mut data = hex("5c 03 5f c1 0a");
    data.extend_from_slice(&stored_certificate(BOB_DER));

    let expected = pieces(&data);
    assert_eq!(
        expected.len(),
        4,
        "a certificate this size takes four commands"
    );

    let mut card = piv_card();
    for command in expected {
        card = card.expect_bytes(command, hex(OK));
    }
    let mut yubikey = YubiKey::replaying(&card);

    let certificate = Certificate::from_bytes(BOB_DER.to_vec()).expect("certificate");
    assert_eq!(
        certificate.write(
            &mut yubikey,
            SlotId::Signature,
            crate::certificate::CertInfo::Uncompressed
        ),
        Ok(())
    );
    card.assert_finished();
}

// --- Configuration and the management key ---

/// Admin data: flags (protected management key) and a PIN timestamp.
const ADMIN_DATA_REPLY: &str = "53 0b 80 09 81 01 02 83 04 00 5e 0d 6b 9000";

#[test]
fn config_reads_admin_data_and_tolerates_unreadable_protected_data() {
    use crate::MgmType;
    use std::time::{Duration, UNIX_EPOCH};

    // The PIN is not verified, so the protected data cannot be read.
    let card = piv_card()
        .expect(GET_ADMIN_DATA, ADMIN_DATA_REPLY)
        .expect(GET_PROTECTED_DATA, "6982");
    let mut yubikey = YubiKey::replaying(&card);

    let config = yubikey.config().expect("config");

    assert_eq!(config.mgm_type, MgmType::Protected);
    assert!(!config.puk_blocked);
    assert!(!config.protected_data_available);
    assert_eq!(
        config.pin_last_changed,
        Some(UNIX_EPOCH + Duration::from_secs(0x6b0d_5e00))
    );
    card.assert_finished();
}

/// Data that exists but cannot be read is an error, not default settings.
#[test]
fn config_fails_when_admin_data_cannot_be_read() {
    let card = piv_card().expect(GET_ADMIN_DATA, "6f00");
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(yubikey.config().err(), Some(Error::GenericError));
    card.assert_finished();
}

/// `GET METADATA` for the management key slot (9b).
const MGM_METADATA: &str = "00 f7 00 9b 00";

#[test]
fn protected_management_key_is_read_back() {
    let key_hex = key_hex();

    let card = piv_card()
        // AES-192 (0a), default PIN policy, touch never, default key: no.
        .expect(MGM_METADATA, "01 01 0a 02 02 00 01 05 01 00 9000")
        .expect(
            GET_PROTECTED_DATA,
            &format!("53 1c 88 1a 89 18 {key_hex} 9000"),
        );
    let mut yubikey = YubiKey::replaying(&card);

    let key = MgmKey::get_protected(&mut yubikey).expect("key");

    assert_eq!(key.as_ref(), KEY);
    assert_eq!(key.algorithm_id(), crate::MgmAlgorithmId::Aes192);
    card.assert_finished();
}

/// A device whose management key is 3DES (03) is refused by name, before
/// the protected data is even requested.
#[test]
fn triple_des_management_key_is_refused() {
    let card = piv_card().expect(MGM_METADATA, "01 01 03 02 02 00 01 05 01 01 9000");
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(
        MgmKey::get_protected(&mut yubikey).err(),
        Some(Error::NotSupported)
    );
    card.assert_finished();
}

/// A manual key is set with or without the touch requirement, and missing
/// metadata afterwards is not an error.
#[test]
fn manual_management_key_is_set() {
    let key_hex = key_hex();
    let key = MgmKey::from_bytes(KEY, None).expect("AES-192 key");

    // The last parameter is ff without touch and fe with it.
    for (require_touch, p2) in [(false, "ff"), (true, "fe")] {
        let card = piv_card()
            .expect(&format!("00 ff ff {p2} 1b 0a 9b 18 {key_hex}"), OK)
            .expect(GET_ADMIN_DATA, "6a82")
            .expect(GET_PROTECTED_DATA, "6982");
        let mut yubikey = YubiKey::replaying(&card);

        assert_eq!(key.set_manual(&mut yubikey, require_touch), Ok(()));
        card.assert_finished();
    }
}

#[test]
fn manual_management_key_that_is_refused_is_an_error() {
    let key_hex = key_hex();
    let key = MgmKey::from_bytes(KEY, None).expect("AES-192 key");

    // Not authenticated with the current key.
    let card = piv_card().expect(&format!("00 ff ff ff 1b 0a 9b 18 {key_hex}"), "6982");
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(
        key.set_manual(&mut yubikey, false),
        Err(Error::GenericError)
    );
    card.assert_finished();
}

// --- Functions behind the `untested` feature ---

#[cfg(feature = "untested")]
#[test]
fn pin_change_sends_both_values_padded() {
    // CHANGE REFERENCE DATA (24) for the PIN (80): current, then new.
    let change = "00 24 00 80 10 31 32 33 34 35 36 ff ff 36 35 34 33 32 31 37 ff";

    let card = piv_card().expect(change, OK);
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(yubikey.change_pin(b"123456", b"6543217"), Ok(()));
    card.assert_finished();

    let card = piv_card().expect(change, "63c1");
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(
        yubikey.change_pin(b"123456", b"6543217"),
        Err(Error::WrongPin { tries: 1 })
    );
    card.assert_finished();

    // A new PIN that is too short is refused before the current one is sent.
    let card = piv_card();
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(yubikey.change_pin(b"123456", b"123"), Err(Error::SizeError));
    card.assert_finished();
}

#[cfg(feature = "untested")]
#[test]
fn pin_retries_are_set_and_zero_is_never_sent() {
    let card = piv_card().expect("00 fa 05 03 00", OK);
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(yubikey.set_pin_retries(5, 3), Ok(()));
    card.assert_finished();

    let card = Replay::new();
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(yubikey.set_pin_retries(0, 3), Err(Error::RangeError));
    card.assert_finished();
}

/// Blocking the PUK presents a wrong one until the card reports none left,
/// then records that in the admin data.
#[cfg(feature = "untested")]
#[test]
fn puk_is_blocked_by_exhausting_its_attempts() {
    // CHANGE REFERENCE DATA for the PUK (81) with a PUK that is wrong.
    let wrong_puk = "00 24 00 81 10 30 42 41 44 46 30 30 44 30 42 41 44 46 30 30 44";

    let card = piv_card()
        .expect(wrong_puk, "63c2")
        .expect(wrong_puk, "63c1")
        .expect(wrong_puk, "63c0")
        // Existing admin flags (protected key) keep their bit; "PUK blocked"
        // (01) is added.
        .expect(GET_ADMIN_DATA, "53 05 80 03 81 01 02 9000")
        .expect("00 db 3f ff 0c 5c 03 5f ff 00 53 05 80 03 81 01 03", OK);
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(yubikey.block_puk(), Ok(()));
    card.assert_finished();
}

/// A card that never reports the PUK as blocked does not hold the loop
/// forever.
#[cfg(feature = "untested")]
#[test]
fn puk_blocking_gives_up_on_a_card_that_never_blocks() {
    let card = piv_card().respond_forever(|_command| hex("63c3"));
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(yubikey.block_puk(), Err(Error::GenericError));
}

#[cfg(feature = "untested")]
#[test]
fn attestation_returns_the_certificate_or_an_error() {
    // ATTEST (f9) for slot 9a.
    let attest = "00 f9 9a 00 00";

    let card = piv_card().expect(attest, "30 03 02 01 01 9000");
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(
        piv::attest(&mut yubikey, SlotId::Authentication).map(|cert| cert.to_vec()),
        Ok(vec![0x30, 0x03, 0x02, 0x01, 0x01])
    );
    card.assert_finished();

    // Not a certificate, and an empty reply.
    for reply in ["31 03 02 01 01 9000", "9000"] {
        let card = piv_card().expect(attest, reply);
        let mut yubikey = YubiKey::replaying(&card);
        assert_eq!(
            piv::attest(&mut yubikey, SlotId::Authentication).err(),
            Some(Error::GenericError)
        );
    }
}

// --- Management applet, key import, reset and the container map (`untested`) ---

#[cfg(feature = "untested")]
const SELECT_MANAGEMENT: &str = "00 a4 04 00 08 a0 00 00 05 27 47 11 17";

/// The manager selects the management applet for every operation, reads the
/// configuration and writes it back changed, all in one go, and hands the
/// key back with PIV selected.
#[cfg(feature = "untested")]
#[test]
fn manager_enables_piv_and_returns_to_piv() {
    use crate::mgm::Manager;

    let card = Replay::new()
        // Opening the manager.
        .expect(SELECT_MANAGEMENT, OK)
        // enable_piv: select again, read, write.
        .expect(SELECT_MANAGEMENT, OK)
        // USB supported 023f, USB enabled 022f (everything but PIV), version.
        .expect(
            "00 1d 00 00 00",
            "0d 01 02 02 3f 03 02 02 2f 05 03 05 07 02 9000",
        )
        // Reboot flag, then USB enabled with the PIV bit (10) added.
        .expect("00 1c 00 00 07 06 0c 00 03 02 02 3f", OK)
        // Handing the key back.
        .expect(SELECT_PIV, OK);

    let mut manager = Manager::new(YubiKey::replaying(&card)).expect("manager");
    assert_eq!(manager.enable_piv(), Ok(()));
    assert!(manager.into_inner().is_ok());
    card.assert_finished();
}

#[cfg(feature = "untested")]
#[test]
fn manager_reports_a_missing_management_applet_and_a_refused_write() {
    use crate::mgm::Manager;

    let card = Replay::new().expect(SELECT_MANAGEMENT, "6a82");
    assert!(matches!(
        Manager::new(YubiKey::replaying(&card)).err(),
        Some(Error::AppletNotFound { .. })
    ));
    card.assert_finished();

    // The configuration is locked: the write is refused.
    let card = Replay::new()
        .expect(SELECT_MANAGEMENT, OK)
        .expect(SELECT_MANAGEMENT, OK)
        .expect("00 1d 00 00 00", "04 03 02 02 2f 9000")
        .expect("00 1c 00 00 07 06 0c 00 03 02 02 3f", "6982");

    let mut manager = Manager::new(YubiKey::replaying(&card)).expect("manager");
    assert_eq!(manager.enable_piv(), Err(Error::GenericError));
    card.assert_finished();
}

/// `GET METADATA` says the slot is empty, so the key is imported: P-256
/// (11) into slot 9c, the scalar as component 06.
#[cfg(feature = "untested")]
#[test]
fn key_import_checks_the_slot_then_sends_the_key() {
    let scalar = [0x5au8; 32];
    let import = format!("00 fe 11 9c 22 06 20 {}", to_hex(&scalar));

    let card = piv_card()
        .expect(SLOT_9C_METADATA, "6a88")
        .expect(&import, OK);
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(
        piv::import_ecc_key(
            &mut yubikey,
            SlotId::Signature,
            AlgorithmId::EccP256,
            &scalar,
            TouchPolicy::Default,
            PinPolicy::Default,
            ExistingKey::Keep,
        ),
        Ok(())
    );
    card.assert_finished();

    // An occupied slot is left alone: nothing follows the metadata read.
    let card = piv_card().expect(SLOT_9C_METADATA, "01 01 11 02 02 02 01 03 01 02 9000");
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(
        piv::import_ecc_key(
            &mut yubikey,
            SlotId::Signature,
            AlgorithmId::EccP256,
            &scalar,
            TouchPolicy::Default,
            PinPolicy::Default,
            ExistingKey::Keep,
        ),
        Err(Error::SlotOccupied {
            slot: SlotId::Signature
        })
    );
    card.assert_finished();

    // Not authenticated with the management key.
    let card = piv_card().expect(&import, "6982");
    let mut yubikey = YubiKey::replaying(&card);

    assert_eq!(
        piv::import_ecc_key(
            &mut yubikey,
            SlotId::Signature,
            AlgorithmId::EccP256,
            &scalar,
            TouchPolicy::Default,
            PinPolicy::Default,
            ExistingKey::Replace,
        ),
        Err(Error::AuthenticationError)
    );
    card.assert_finished();
}

#[cfg(feature = "untested")]
#[test]
fn device_reset_sends_the_reset_command() {
    let card = piv_card().expect("00 fb 00 00 00", OK);
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(yubikey.reset_device(), Ok(()));
    card.assert_finished();

    // Refused unless both the PIN and the PUK are blocked.
    let card = piv_card().expect("00 fb 00 00 00", "6985");
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(yubikey.reset_device(), Err(Error::GenericError));
    card.assert_finished();
}

/// A container record with a distinct value in every position and a valid
/// slot (9c) where the slot goes.
#[cfg(feature = "untested")]
fn container_record() -> [u8; 107] {
    let mut record: [u8; 107] = core::array::from_fn(|i| i as u8);
    record[80] = 0x9c;
    record
}

#[cfg(feature = "untested")]
#[test]
fn container_map_is_read_and_written() {
    use crate::MsContainer;

    let get_map = "00 cb 3f ff 05 5c 03 5f ff 10";
    let record = container_record();
    // 53 { 81 { one 107-byte record } }
    let stored = format!("53 6d 81 6b {}", to_hex(&record));

    // Nothing stored.
    let card = piv_card().expect(get_map, "6a82");
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(
        MsContainer::read_mscmap(&mut yubikey).map(|map| map.len()),
        Ok(0)
    );
    card.assert_finished();

    // One record stored.
    let card = piv_card().expect(get_map, &format!("{stored} 9000"));
    let mut yubikey = YubiKey::replaying(&card);
    let map = MsContainer::read_mscmap(&mut yubikey).expect("map");
    assert_eq!(map.len(), 1);
    assert_eq!(map[0].slot, SlotId::Signature);
    assert_eq!(map[0].to_bytes(), record);
    card.assert_finished();

    // Writing it back sends the same object.
    let card = piv_card().expect(&format!("00 db 3f ff 74 5c 03 5f ff 10 {stored}"), OK);
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(MsContainer::write_mscmap(&mut yubikey, &map), Ok(()));
    card.assert_finished();

    // Writing an empty map clears the object.
    let card = piv_card().expect("00 db 3f ff 07 5c 03 5f ff 10 53 00", OK);
    let mut yubikey = YubiKey::replaying(&card);
    assert_eq!(MsContainer::write_mscmap(&mut yubikey, &[]), Ok(()));
    card.assert_finished();
}

// --- The scripted card itself ---
//
// The tests above are only worth something if a deviation from the script
// fails them, so that is checked here.

#[test]
#[should_panic(expected = "different command than the script expects")]
fn scripted_card_rejects_a_different_command() {
    let card = Replay::new().expect(PROBE, PIN_NOT_VERIFIED);
    card.transmit(&hex(SELECT_PIV));
}

#[test]
#[should_panic(expected = "after the script ended")]
fn scripted_card_rejects_an_extra_command() {
    let card = Replay::new();
    card.transmit(&hex(PROBE));
}

#[test]
#[should_panic(expected = "never sent")]
fn scripted_card_notices_commands_that_were_not_sent() {
    let card = Replay::new().expect(PROBE, PIN_NOT_VERIFIED);
    card.assert_finished();
}
