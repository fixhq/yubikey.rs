//! YubiKey PC/SC transactions

// The command layer handles lengths and data that come from the device, so
// indexing and unchecked arithmetic are not allowed in it. (The unit tests
// and the scripted card at the end of the file are exempt.)
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use crate::{
    Buffer, ObjectId,
    apdu::Response,
    apdu::{Apdu, Ins, StatusWords},
    consts::{CB_BUF_MAX, CB_OBJ_MAX},
    error::{Error, Result},
    mgm::MgmKey,
    piv::{self, AlgorithmId, SlotId},
    serialization::*,
    yubikey::*,
};
use log::{error, trace, warn};
use zeroize::Zeroizing;

#[cfg(feature = "untested")]
use crate::mgm::{DeviceConfig, DeviceInfo, Lock};

/// Shortest and longest PIN or PUK the device accepts, in bytes.
const CB_PIN_MIN: usize = 6;
const CB_PIN_MAX: usize = 8;

/// Checks that a PIN or PUK has a length the device could accept.
///
/// A value outside 6 to 8 bytes can never be correct, yet presenting it would
/// still use up one of the remaining attempts, so it is refused here before
/// anything is sent.
pub(crate) fn check_pin_length(pin: &[u8]) -> Result<()> {
    if (CB_PIN_MIN..=CB_PIN_MAX).contains(&pin.len()) {
        Ok(())
    } else {
        Err(Error::SizeError)
    }
}

/// Maps the status of a `VERIFY` command to a result.
fn pin_status_result(status_words: StatusWords) -> Result<()> {
    match status_words {
        StatusWords::Success => Ok(()),
        StatusWords::AuthBlockedError => Err(Error::WrongPin { tries: 0 }),
        StatusWords::VerifyFailError { tries } => Err(Error::WrongPin { tries }),
        _ => Err(Error::GenericError),
    }
}

#[cfg(feature = "untested")]
pub(crate) enum ChangeRefAction {
    ChangePin,
    ChangePuk,
    UnblockPin,
}

/// Builds the command data for a signing or decryption `GENERAL AUTHENTICATE`:
/// a `7c` template holding an empty `82` (asks for the result) followed by the
/// input under `81` (sign) or `85` (key agreement).
///
/// The input length is checked against what the algorithm accepts. Ed25519
/// signs the message itself rather than a digest, so it accepts any length up
/// to what fits in the device's command buffer ([`CB_BUF_MAX`] including the
/// TLV headers, which leaves 3062 bytes of message).
pub(crate) fn authenticate_request(
    input: &[u8],
    algorithm: AlgorithmId,
    decipher: bool,
) -> Result<Buffer> {
    let in_len = input.len();

    match algorithm {
        AlgorithmId::Rsa2048 => {
            if in_len != 256 {
                return Err(Error::SizeError);
            }
        }
        AlgorithmId::Rsa3072 => {
            if in_len != 384 {
                return Err(Error::SizeError);
            }
        }
        AlgorithmId::Rsa4096 => {
            if in_len != 512 {
                return Err(Error::SizeError);
            }
        }
        AlgorithmId::EccP256 | AlgorithmId::EccP384 => {
            // A digest is at most the size of a field element. A peer's
            // public key is an uncompressed point: 0x04, then two elements.
            let (key_len, point_len) = if let AlgorithmId::EccP256 = algorithm {
                (32, 65)
            } else {
                (48, 97)
            };

            if (!decipher && in_len > key_len) || (decipher && in_len != point_len) {
                return Err(Error::SizeError);
            }
        }
        AlgorithmId::X25519 => {
            if !decipher {
                return Err(Error::NotSupported);
            }
            if in_len != 32 {
                return Err(Error::SizeError);
            }
        }
        AlgorithmId::Ed25519 => {
            if decipher {
                return Err(Error::NotSupported);
            }
        }
    }

    let data_tag = match (algorithm, decipher) {
        (AlgorithmId::EccP256, true)
        | (AlgorithmId::EccP384, true)
        | (AlgorithmId::X25519, true) => 0x85,
        _ => 0x81,
    };

    // Sizes come from `tlv_size`, which uses the same thresholds as the code
    // that writes the length fields, so they always match what gets written.
    // The inner part is the empty `82` field (two bytes) and the data field.
    let inner_len = tlv_size(in_len)
        .and_then(|data_field| data_field.checked_add(2))
        .ok_or(Error::SizeError)?;
    let total_len = tlv_size(inner_len).ok_or(Error::SizeError)?;

    if total_len > CB_BUF_MAX {
        return Err(Error::SizeError);
    }

    let mut request = Zeroizing::new(vec![0u8; total_len]);

    let written = Tlv::write_as(&mut request, 0x7c, inner_len, |buf| {
        let offset = Tlv::write(buf, 0x82, &[])?;
        let data_field = buf.get_mut(offset..).ok_or(Error::SizeError)?;

        // The data field must fill exactly what is left of the template.
        if Tlv::write(data_field, data_tag, input)? != data_field.len() {
            return Err(Error::SizeError);
        }

        Ok(())
    })?;

    if written != total_len {
        return Err(Error::SizeError);
    }

    Ok(request)
}

/// Adds a piece of a response to what has been collected so far, refusing to
/// go past `max_out` (the capacity reserved for it).
fn append_response(out_data: &mut Vec<u8>, piece: &[u8], max_out: usize) -> Result<()> {
    let wanted = out_data.len().checked_add(piece.len());

    if wanted.is_none_or(|wanted| wanted > max_out) {
        error!(
            "output buffer too small: the response does not fit in {} bytes",
            max_out
        );

        return Err(Error::SizeError);
    }

    out_data.extend_from_slice(piece);
    Ok(())
}

/// A connection to a card.
///
/// Outside of this crate's own unit tests there is exactly one kind: a PC/SC
/// card. The test build adds a scripted card (see [`replay`]) so that whole
/// command exchanges can be checked without hardware.
pub(crate) enum Connection {
    /// A card reached through PC/SC.
    Pcsc(pcsc::Card),

    /// A scripted card that replays canned responses.
    #[cfg(test)]
    Replay(replay::Replay),
}

impl From<pcsc::Card> for Connection {
    fn from(card: pcsc::Card) -> Self {
        Self::Pcsc(card)
    }
}

impl Connection {
    /// Begin an exclusive transaction with the card.
    pub(crate) fn transaction(&mut self) -> Result<Transaction<'_>> {
        Ok(Transaction {
            inner: match self {
                Self::Pcsc(card) => Channel::Pcsc(card.transaction()?),
                #[cfg(test)]
                Self::Replay(replay) => Channel::Replay(replay),
            },
        })
    }

    /// Reset the card and reconnect to it.
    #[cfg(feature = "untested")]
    pub(crate) fn reconnect(&mut self) -> Result<()> {
        match self {
            Self::Pcsc(card) => Ok(card.reconnect(
                pcsc::ShareMode::Shared,
                pcsc::Protocols::T1,
                pcsc::Disposition::ResetCard,
            )?),
            #[cfg(test)]
            Self::Replay(_) => Ok(()),
        }
    }

    /// Disconnect from the card. On failure the connection is handed back.
    pub(crate) fn disconnect(
        self,
        disposition: pcsc::Disposition,
    ) -> core::result::Result<(), (Self, Error)> {
        match self {
            Self::Pcsc(card) => card
                .disconnect(disposition)
                .map_err(|(card, e)| (Self::Pcsc(card), e.into())),
            #[cfg(test)]
            Self::Replay(_) => Ok(()),
        }
    }
}

/// What a [`Transaction`] sends its commands through.
enum Channel<'tx> {
    Pcsc(pcsc::Transaction<'tx>),
    #[cfg(test)]
    Replay(&'tx replay::Replay),
}

/// Exclusive transaction with the YubiKey's PC/SC card.
pub(crate) struct Transaction<'tx> {
    inner: Channel<'tx>,
}

impl<'tx> Transaction<'tx> {
    /// Transmit a single serialized APDU to the card this transaction is open
    /// with and receive a response.
    ///
    /// This is a wrapper for the raw `SCardTransmit` function and operates on
    /// single APDU messages at a time. For larger messages that need to be
    /// split into multiple APDUs, use the [`Transaction::transfer_data`]
    /// method instead.
    pub fn transmit(&self, send_buffer: &[u8], recv_len: usize) -> Result<Vec<u8>> {
        // Do not log `send_buffer` contents: the serialized APDU may carry
        // PINs, PUKs, management keys, or imported private key material. The
        // redacted `Apdu` header is already traced in `Apdu::transmit`.
        trace!(">>> {} byte APDU", send_buffer.len());

        #[cfg(not(test))]
        let Channel::Pcsc(inner) = &self.inner;

        #[cfg(test)]
        let inner = match &self.inner {
            Channel::Pcsc(inner) => inner,
            Channel::Replay(replay) => return Ok(replay.transmit(send_buffer)),
        };

        let mut recv_buffer = vec![0u8; recv_len];

        let len = inner.transmit(send_buffer, recv_buffer.as_mut())?.len();

        recv_buffer.truncate(len);
        Ok(recv_buffer)
    }

    /// Select PIV application.
    pub fn select_piv_application(&self) -> Result<()> {
        self.select_application(
            piv::APPLET_ID,
            piv::APPLET_NAME,
            "failed selecting application",
        )
    }

    /// Make sure the PIV application is the one selected on the card.
    ///
    /// The card is opened in shared mode, so between two of our transactions
    /// another program (an OpenPGP agent, a management tool) may have selected
    /// a different application. Commands sent after that, including a
    /// `VERIFY` carrying the PIN, would be handled by that other application.
    ///
    /// The check is a `VERIFY` with no data, which PIV answers with the PIN
    /// status and which never uses up a PIN attempt. Any other answer means
    /// PIV is not selected, and it is selected again. Selecting resets the
    /// PIN and management key authentication, but the other program's own
    /// `SELECT` already did that.
    pub fn ensure_piv_selected(&self) -> Result<()> {
        match self.pin_status() {
            // PIV answered: the PIN is verified, or it is not and tries remain
            // (or it is blocked).
            Ok(()) | Err(Error::WrongPin { .. }) => Ok(()),
            // Could not talk to the card at all.
            Err(e @ Error::PcscError { .. }) => Err(e),
            Err(_) => {
                warn!(
                    "PIV application was not selected (another program may be using the card); \
                     selecting it again"
                );
                self.select_piv_application()
            }
        }
    }

    /// Select application.
    pub fn select_application(
        &self,
        applet: &[u8],
        applet_name: &'static str,
        error: &'static str,
    ) -> Result<()> {
        let response = Apdu::new(Ins::SelectApplication)
            .p1(0x04)
            .data(applet)?
            .transmit(self, 0xFF)
            .inspect_err(|e| error!("failed communicating with card: '{}'", e))?;

        if !response.is_success() {
            error!("{}: {:04x}", error, response.status_words().code());
            return Err(match response.status_words() {
                StatusWords::NotFoundError => Error::AppletNotFound { applet_name },
                _ => Error::GenericError,
            });
        }

        Ok(())
    }

    /// Get the version of the PIV application installed on the YubiKey.
    pub fn get_version(&self) -> Result<Version> {
        // get version from device
        let response = Apdu::new(Ins::GetVersion).transmit(self, 261)?;

        if !response.is_success() {
            return Err(Error::GenericError);
        }

        // The emptiness check alone would let a 1- or 2-byte success response
        // reach `[..3]` and panic; slice with `get(..)` so a short response
        // returns an error instead.
        let version: [u8; 3] = response
            .data()
            .get(..3)
            .ok_or(Error::SizeError)?
            .try_into()?;
        Ok(Version::new(version))
    }

    /// Get YubiKey device serial number.
    pub fn get_serial(&self) -> Result<Serial> {
        let response = Apdu::new(Ins::GetSerial).transmit(self, 0xFF)?;

        if !response.is_success() {
            error!(
                "failed retrieving serial number: {:04x}",
                response.status_words().code()
            );
            return Err(Error::GenericError);
        }

        response.data().try_into()
    }

    /// Read metadata
    pub(crate) fn get_metadata(&self, slot: SlotId) -> Result<piv::SlotMetadata> {
        let response = Apdu::new(Ins::GetMetadata)
            .p2(slot.into())
            .transmit(self, CB_OBJ_MAX)?;

        match response.status_words() {
            StatusWords::Success => {
                let buf = Buffer::new(response.data().into());
                piv::SlotMetadata::try_from(buf)
            }
            StatusWords::ReferenceDataNotFoundError => Err(Error::NotFound),
            // Requires firmware 5.3.0
            StatusWords::NotSupportedError => Err(Error::NotSupported),
            _ => Err(Error::GenericError),
        }
    }

    /// Verify device PIN.
    ///
    /// The PIN must be 6 to 8 bytes; any other length is refused with
    /// [`Error::SizeError`] without contacting the device.
    pub fn verify_pin(&self, pin: &[u8]) -> Result<()> {
        check_pin_length(pin)?;

        let mut data = Zeroizing::new([0xff; CB_PIN_MAX]);
        data.get_mut(..pin.len())
            .ok_or(Error::SizeError)?
            .copy_from_slice(pin);

        let response = Apdu::new(Ins::Verify)
            .params(0x00, 0x80)
            .data(data.as_slice())?
            .transmit(self, 261)?;

        pin_status_result(response.status_words())
    }

    /// Ask the device whether the PIN is verified, without presenting one.
    ///
    /// Returns `Ok(())` if it is, and [`Error::WrongPin`] with the remaining
    /// attempts if it is not. A `VERIFY` with no data never uses an attempt;
    /// sending padding instead would.
    fn pin_status(&self) -> Result<()> {
        let response = Apdu::new(Ins::Verify)
            .params(0x00, 0x80)
            .transmit(self, 261)?;

        pin_status_result(response.status_words())
    }

    /// Change the PIN.
    #[cfg(feature = "untested")]
    pub fn change_ref(
        &self,
        action: ChangeRefAction,
        current_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<()> {
        // Both values are checked before anything is sent: a malformed current
        // value would cost an attempt, and a malformed new one cannot be set.
        check_pin_length(current_pin)?;
        check_pin_length(new_pin)?;

        const PIN: u8 = 0x80;
        const PUK: u8 = 0x81;

        let templ = match action {
            ChangeRefAction::ChangePin => [0, Ins::ChangeReference.code(), 0, PIN],
            ChangeRefAction::ChangePuk => [0, Ins::ChangeReference.code(), 0, PUK],
            ChangeRefAction::UnblockPin => [0, Ins::ResetRetry.code(), 0, PIN],
        };

        // Two fields of `CB_PIN_MAX` bytes, each padded with 0xff.
        let mut indata = Zeroizing::new([0xff; 2 * CB_PIN_MAX]);
        let (current_field, new_field) = indata.split_at_mut(CB_PIN_MAX);

        current_field
            .get_mut(..current_pin.len())
            .ok_or(Error::SizeError)?
            .copy_from_slice(current_pin);
        new_field
            .get_mut(..new_pin.len())
            .ok_or(Error::SizeError)?
            .copy_from_slice(new_pin);

        let status_words = self
            .transfer_data(&templ, indata.as_ref(), 0xFF)?
            .status_words();

        match status_words {
            StatusWords::Success => Ok(()),
            StatusWords::AuthBlockedError => Err(Error::PinLocked),
            StatusWords::VerifyFailError { tries } => Err(Error::WrongPin { tries }),
            _ => {
                error!(
                    "failed changing pin, token response code: {:x}.",
                    status_words.code()
                );
                Err(Error::GenericError)
            }
        }
    }

    /// Set the management key (MGM).
    pub fn set_mgm_key(&self, new_key: &MgmKey, require_touch: bool) -> Result<()> {
        let p2 = if require_touch { 0xfe } else { 0xff };

        // Build the payload in a `Zeroizing` buffer so the raw management key is
        // wiped when this call returns, matching `verify_pin` and `MgmKey`'s own
        // `ZeroizeOnDrop`.
        let mut data = Zeroizing::new(Vec::with_capacity(usize::from(new_key.key_size()) + 3));
        data.push(new_key.algorithm_id().into());
        data.push(KEY_CARDMGM);
        data.push(new_key.key_size());
        data.extend_from_slice(new_key.as_ref());

        let status_words = Apdu::new(Ins::SetMgmKey)
            .params(0xff, p2)
            .data(data.as_slice())?
            .transmit(self, 261)?
            .status_words();

        if !status_words.is_success() {
            return Err(Error::GenericError);
        }

        Ok(())
    }

    /// Perform a YubiKey operation which requires authentication.
    ///
    /// This is the common backend for all public key encryption and signing
    /// operations.
    pub(crate) fn authenticated_command(
        &self,
        sign_in: &[u8],
        algorithm: AlgorithmId,
        key: SlotId,
        decipher: bool,
    ) -> Result<Buffer> {
        let templ = [0, Ins::Authenticate.code(), algorithm.into(), key.into()];
        let request = authenticate_request(sign_in, algorithm, decipher)?;

        let response = self
            .transfer_data(&templ, &request, 1024)
            .inspect_err(|e| error!("sign command failed to communicate: {}", e))?;

        if !response.is_success() {
            error!("failed sign command with code {:x}", response.code());

            if response.status_words() == StatusWords::SecurityStatusError {
                return Err(Error::AuthenticationError);
            } else {
                return Err(Error::GenericError);
            }
        }

        let (_, outer_tlv) = Tlv::parse(response.data())?;

        // skip the first 7c tag
        if outer_tlv.tag != 0x7c {
            error!("failed parsing signature reply (0x7c byte)");
            return Err(Error::ParseError);
        }

        let (_, inner_tlv) = Tlv::parse(outer_tlv.value)?;

        // skip the 82 tag
        if inner_tlv.tag != 0x82 {
            error!("failed parsing signature reply (0x82 byte)");
            return Err(Error::ParseError);
        }

        Ok(Buffer::new(inner_tlv.value.into()))
    }

    /// Send/receive large amounts of data to/from the YubiKey, splitting long
    /// messages into smaller APDU-sized messages (using the provided APDU
    /// template to construct them), and then sending those via
    /// [`Transaction::transmit`].
    ///
    /// `templ` is the command header: class, instruction and two parameters.
    pub fn transfer_data(
        &self,
        templ: &[u8; 4],
        in_data: &[u8],
        max_out: usize,
    ) -> Result<Response> {
        /// Most data one command can carry.
        const CHUNK: usize = 0xff;
        /// Class byte that tells the card more pieces of this command follow.
        const CLA_MORE_FOLLOWS: u8 = 0x10;

        let [cla_last, ins, p1, p2] = *templ;

        // Reserve the whole output bound up front. `out_data` accumulates
        // possibly-secret response bytes (decrypted plaintext, key material read
        // back); growing it with `extend_from_slice` would reallocate and leave
        // unwiped copies on the heap. `append_response` errors out before the
        // content can exceed `max_out`, so this capacity is never outgrown.
        // `Zeroizing` also wipes the partial buffer on the early-return abort
        // paths below, where it would otherwise be stranded unzeroized; the
        // success paths `mem::take` it into `Response`, which zeroizes on drop.
        let mut out_data = Zeroizing::new(Vec::with_capacity(max_out));
        let mut sw;

        let mut unsent = in_data;

        loop {
            // Every piece but the last is a full chunk sent with the "more
            // follows" class; the last carries whatever is left (possibly
            // nothing) with the command's own class.
            let (piece, rest, cla) = match unsent.split_at_checked(CHUNK) {
                Some((piece, rest)) if !rest.is_empty() => (piece, rest, CLA_MORE_FOLLOWS),
                _ => (unsent, &[][..], cla_last),
            };

            trace!("going to send {} bytes in this go", piece.len());

            let response = Apdu::new(ins)
                .cla(cla)
                .params(p1, p2)
                .data(piece)?
                .transmit(self, 261)?;

            sw = response.status_words();

            match sw {
                StatusWords::Success | StatusWords::BytesRemaining { .. } => (),
                // The card refused the command. That is a result, not a
                // transport failure: it is handed back with its status words,
                // and every caller checks them before using the data.
                _ => return Ok(Response::new(sw, core::mem::take(&mut *out_data))),
            }

            append_response(&mut out_data, response.data(), max_out)?;

            unsent = rest;
            if unsent.is_empty() {
                break;
            }
        }

        while let StatusWords::BytesRemaining { len } = sw {
            trace!("The card indicates there is {} bytes more data for us", len);

            let response = Apdu::new(Ins::GetResponseApdu).transmit(self, 261)?;
            sw = response.status_words();

            match sw {
                StatusWords::Success | StatusWords::BytesRemaining { .. } => (),
                _ => return Ok(Response::new(sw, vec![])),
            }

            if response.data().is_empty() {
                error!("card indicated BytesRemaining but returned no data");
                return Err(Error::GenericError);
            }

            append_response(&mut out_data, response.data(), max_out)?;
        }

        Ok(Response::new(sw, core::mem::take(&mut *out_data)))
    }

    /// Fetch an object.
    pub fn fetch_object(&self, object_id: ObjectId) -> Result<Buffer> {
        let mut indata = [0u8; 5];
        let templ = [0, Ins::GetData.code(), 0x3f, 0xff];

        let inlen = set_object(object_id, &mut indata)?;
        let request = indata.get(..inlen).ok_or(Error::SizeError)?;

        let response = self.transfer_data(&templ, request, CB_BUF_MAX)?;

        if !response.is_success() {
            return Err(match response.status_words() {
                StatusWords::NotFoundError => Error::NotFound,
                // e.g. reading PIN-protected data before the PIN is verified
                StatusWords::SecurityStatusError => Error::AuthenticationError,
                _ => Error::GenericError,
            });
        }

        let (remaining, tlv) = Tlv::parse(response.data())?;

        if !remaining.is_empty() {
            error!(
                "invalid length indicated in object: {} bytes follow the {} the object declares",
                remaining.len(),
                tlv.value.len()
            );

            return Err(Error::SizeError);
        }

        Ok(Zeroizing::new(tlv.value.to_vec()))
    }

    /// Save an object.
    pub fn save_object(&self, object_id: ObjectId, indata: &[u8]) -> Result<()> {
        let templ = [0, Ins::PutData.code(), 0x3f, 0xff];

        // `indata` may be secret (e.g. the PIN-protected management key written via
        // `ProtectedData`); keep the serialized object in a zeroizing buffer so the
        // plaintext isn't stranded on the stack after transmission.
        let mut data = Zeroizing::new([0u8; CB_BUF_MAX]);

        if indata.len() > CB_OBJ_MAX {
            return Err(Error::SizeError);
        }

        let header_len = set_object(object_id, &mut data[..])?;
        let object_len = Tlv::write(
            data.get_mut(header_len..).ok_or(Error::SizeError)?,
            0x53,
            indata,
        )?;

        let request = header_len
            .checked_add(object_len)
            .and_then(|len| data.get(..len))
            .ok_or(Error::SizeError)?;

        let status_words = self.transfer_data(&templ, request, 255)?.status_words();

        match status_words {
            StatusWords::Success => Ok(()),
            StatusWords::SecurityStatusError => Err(Error::AuthenticationError),
            _ => Err(Error::GenericError),
        }
    }

    /// Write configuration to the YubiKey
    #[cfg(feature = "untested")]
    pub fn write_config(
        &mut self,
        config: DeviceConfig,
        current_lock: Option<Lock>,
        new_lock: Option<Lock>,
    ) -> Result<()> {
        let data = config.as_tlv(true, current_lock, new_lock)?;

        let response = Apdu::new(Ins::WriteConfig)
            .params(0x00, 0x00)
            .data(&data)?
            .transmit(self, 2)?;

        if !response.is_success() {
            error!(
                "Unable to write_config: {:04x}",
                response.status_words().code()
            );
            return Err(Error::GenericError);
        }

        Ok(())
    }

    /// Write configuration to the YubiKey
    #[cfg(feature = "untested")]
    pub fn read_config(&mut self) -> Result<DeviceInfo> {
        let response = Apdu::new(Ins::ReadConfig)
            .params(0x00, 0x00)
            .transmit(self, CB_BUF_MAX + 2)?;

        if !response.is_success() {
            error!(
                "Unable to read configuration: {:04x}",
                response.status_words().code()
            );
            return Err(Error::GenericError);
        }

        let data = response.data();
        DeviceInfo::parse(data)
    }
}

/// A scripted card for unit tests.
///
/// A test lists the commands it expects the library to send, in order, with
/// the response to give for each. Sending anything else, or anything more,
/// fails the test on the spot, so a script also proves what was *not* sent
/// (for example: no key was written after a failed check).
#[cfg(test)]
pub(crate) mod replay {
    use std::{cell::RefCell, collections::VecDeque, rc::Rc};

    /// Status words appended to responses.
    pub(crate) const OK: &str = "9000";

    /// Computes a response from the command it is given.
    type Responder = Box<dyn FnMut(&[u8]) -> Vec<u8>>;

    enum Step {
        /// This exact command gets this response.
        Exact { command: Vec<u8>, response: Vec<u8> },
        /// The response is computed from the command (for exchanges that
        /// contain random data).
        Computed(Responder),
        /// Every remaining command is answered by this responder.
        Forever(Responder),
    }

    /// Handle to the script. Clones share the same script, so a test can keep
    /// one to check afterwards that every step was used.
    #[derive(Clone, Default)]
    pub(crate) struct Replay(Rc<RefCell<VecDeque<Step>>>);

    /// Parses hex with optional spaces.
    pub(crate) fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert!(
            digits.len().is_multiple_of(2),
            "odd number of hex digits in {text:?}"
        );

        digits
            .chunks(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("ascii");
                u8::from_str_radix(pair, 16).unwrap_or_else(|_| panic!("bad hex in {text:?}"))
            })
            .collect()
    }

    fn show(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    impl Replay {
        pub(crate) fn new() -> Self {
            Self::default()
        }

        /// Expect `command` next and answer with `response` (both hex, the
        /// response including its status words).
        pub(crate) fn expect(self, command: &str, response: &str) -> Self {
            self.0.borrow_mut().push_back(Step::Exact {
                command: hex(command),
                response: hex(response),
            });
            self
        }

        /// Like [`Replay::expect`], with the command and response as bytes.
        pub(crate) fn expect_bytes(self, command: Vec<u8>, response: Vec<u8>) -> Self {
            self.0
                .borrow_mut()
                .push_back(Step::Exact { command, response });
            self
        }

        /// Answer the next command with whatever `respond` returns for it.
        pub(crate) fn respond_with(self, respond: impl FnMut(&[u8]) -> Vec<u8> + 'static) -> Self {
            self.0
                .borrow_mut()
                .push_back(Step::Computed(Box::new(respond)));
            self
        }

        /// Answer this and every later command with whatever `respond`
        /// returns: a card that can say anything, any number of times.
        pub(crate) fn respond_forever(
            self,
            respond: impl FnMut(&[u8]) -> Vec<u8> + 'static,
        ) -> Self {
            self.0
                .borrow_mut()
                .push_back(Step::Forever(Box::new(respond)));
            self
        }

        /// The card side of a transmit.
        pub(crate) fn transmit(&self, command: &[u8]) -> Vec<u8> {
            if let Some(Step::Forever(respond)) = self.0.borrow_mut().front_mut() {
                return respond(command);
            }

            let step = self.0.borrow_mut().pop_front();

            match step {
                Some(Step::Exact {
                    command: expected,
                    response,
                }) => {
                    assert_eq!(
                        show(command),
                        show(&expected),
                        "the library sent a different command than the script expects"
                    );
                    response
                }
                Some(Step::Computed(mut respond)) => respond(command),
                Some(Step::Forever(_)) => unreachable!("handled above"),
                None => panic!(
                    "the library sent a command after the script ended: {}",
                    show(command)
                ),
            }
        }

        /// Panics unless every scripted step was used.
        pub(crate) fn assert_finished(&self) {
            let left = self.0.borrow().len();
            assert_eq!(left, 0, "{left} scripted command(s) were never sent");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{authenticate_request, check_pin_length, pin_status_result};
    use crate::{Error, apdu::StatusWords, consts::CB_BUF_MAX, piv::AlgorithmId};

    #[test]
    fn pin_must_be_six_to_eight_bytes() {
        for len in [6, 7, 8] {
            assert_eq!(check_pin_length(&vec![b'1'; len]), Ok(()), "{len} bytes");
        }

        // Too short (including empty) or too long: refused before it can
        // cost an attempt.
        for len in [0, 1, 5, 9, 16] {
            assert_eq!(
                check_pin_length(&vec![b'1'; len]),
                Err(Error::SizeError),
                "{len} bytes"
            );
        }
    }

    #[test]
    fn verify_status_words_map_to_pin_results() {
        assert_eq!(pin_status_result(StatusWords::Success), Ok(()));
        assert_eq!(
            pin_status_result(StatusWords::VerifyFailError { tries: 2 }),
            Err(Error::WrongPin { tries: 2 })
        );
        assert_eq!(
            pin_status_result(StatusWords::AuthBlockedError),
            Err(Error::WrongPin { tries: 0 })
        );
        assert_eq!(
            pin_status_result(StatusWords::NotSupportedError),
            Err(Error::GenericError)
        );
    }

    /// Largest Ed25519 message that fits the device's command buffer.
    const ED25519_MAX: usize = CB_BUF_MAX - 10;

    fn request(input: &[u8], algorithm: AlgorithmId, decipher: bool) -> Result<Vec<u8>, Error> {
        authenticate_request(input, algorithm, decipher).map(|buf| buf.to_vec())
    }

    #[test]
    fn short_ed25519_message_layout() {
        let message = [0xa5; 5];
        let mut expected = vec![0x7c, 0x09, 0x82, 0x00, 0x81, 0x05];
        expected.extend_from_slice(&message);

        assert_eq!(request(&message, AlgorithmId::Ed25519, false), Ok(expected));
    }

    /// 255 bytes is the last length that takes a two-byte length field; the
    /// request used to be rejected because the size was pre-computed with a
    /// different threshold than the one used to write it.
    #[test]
    fn length_boundaries_are_encoded_consistently() {
        for (len, data_header, outer_header) in [
            (127, vec![0x81, 0x7f], vec![0x7c, 0x81, 0x83]),
            (128, vec![0x81, 0x81, 0x80], vec![0x7c, 0x81, 0x85]),
            (255, vec![0x81, 0x81, 0xff], vec![0x7c, 0x82, 0x01, 0x04]),
            (
                256,
                vec![0x81, 0x82, 0x01, 0x00],
                vec![0x7c, 0x82, 0x01, 0x06],
            ),
        ] {
            let message = vec![0x11; len];
            let mut expected = outer_header;
            expected.extend_from_slice(&[0x82, 0x00]);
            expected.extend_from_slice(&data_header);
            expected.extend_from_slice(&message);

            assert_eq!(
                request(&message, AlgorithmId::Ed25519, false),
                Ok(expected),
                "message length {len}"
            );
        }
    }

    #[test]
    fn ed25519_message_is_limited_by_the_command_buffer() {
        let largest = request(&vec![0; ED25519_MAX], AlgorithmId::Ed25519, false)
            .expect("largest message fits");
        assert_eq!(largest.len(), CB_BUF_MAX);

        assert_eq!(
            request(&vec![0; ED25519_MAX + 1], AlgorithmId::Ed25519, false),
            Err(Error::SizeError)
        );
    }

    #[test]
    fn input_length_must_match_the_algorithm() {
        assert!(request(&[0; 256], AlgorithmId::Rsa2048, false).is_ok());
        assert_eq!(
            request(&[0; 255], AlgorithmId::Rsa2048, false),
            Err(Error::SizeError)
        );

        assert!(request(&[0; 32], AlgorithmId::EccP256, false).is_ok());
        assert_eq!(
            request(&[0; 33], AlgorithmId::EccP256, false),
            Err(Error::SizeError)
        );
        assert_eq!(
            request(&[0; 49], AlgorithmId::EccP384, false),
            Err(Error::SizeError)
        );
    }

    #[test]
    fn key_agreement_uses_its_own_tag() {
        let point = [0x04; 65];
        let ecdh = request(&point, AlgorithmId::EccP256, true).expect("valid point length");
        assert_eq!(&ecdh[..6], &[0x7c, 0x45, 0x82, 0x00, 0x85, 0x41]);

        let x25519 = request(&[0x09; 32], AlgorithmId::X25519, true).expect("valid key length");
        assert_eq!(&x25519[..6], &[0x7c, 0x24, 0x82, 0x00, 0x85, 0x20]);
    }

    #[test]
    fn unsupported_operations_are_refused() {
        assert_eq!(
            request(&[0; 32], AlgorithmId::X25519, false),
            Err(Error::NotSupported)
        );
        assert_eq!(
            request(&[0; 32], AlgorithmId::Ed25519, true),
            Err(Error::NotSupported)
        );
    }
}
