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
