# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Fork Changes

- Fix: infinite loop in block_puk
- Fix: Change `CachedPin` from `Vec<u8>` to `Zeroizing<Vec<u8>>` so cached PINs are zeroed on drop
- Fix: Handle get_pin_retries error gracefully in CLI status command
- Fix: Derive Hash on Version to match Eq and enable use as HashMap/HashSet key
- Fix: Propagate cert.to_der() error in CLI terminal display instead of panicking
- Fix: Derive Ord/PartialOrd on Version instead of manual implementation
- Fix: Remove redundant slice indexing in transfer_data
- Fix: Remove dead code in read_config that allocated an unused buffer
- Fix: Tests
- Fix: Refactor generate() TLV encoding to build inner content before wrapping with container tag
- Fix: Review audit exceptions
- Fix: Zeroize MgmKey on drop to prevent key material from persisting in stack memory
- Fix: Replace unchecked slice indexing with bounds-checked .get() in read_public_key
- Fix: Correct unsigned underflow in transfer_data output buffer size check
- Fix: Add bounds checks in get_length and has_valid_length to prevent panic on truncated TLV data
- Fix: Break BytesRemaining loop when card returns empty response to prevent infinite loop
- Fix: Add length guard before slicing authentication response in MGM key verification
- Fix: Align get_length_size boundary with set_length to prevent TLV corruption at length 255
- Fix: Slice authentication response to exact challenge length to prevent ct_eq length mismatch
- Fix: Guard against negative new_len in set_item() to prevent signed-to-unsigned wraparound on malicious metadata
- Fix: Include missing dq component in RsaKeyData::total_len() to prevent KEYDATA_LEN overflow guard bypass
- Fix: Replace panicking assert!/expect with Result returns in Apdu::data() and Tlv::write_as closure
- Add Support for AES Management Keys
- Dependencies Upgraded 2026-04-06
- Dependencies Upgraded 2026-12-09: `rsa 0.10.0` (final release) and `ecdsa 0.17.1` (`0.17.0` was yanked); all requirements now name full versions
- MSRV is now 1.100
- 2024 edition upgrade
- Fix: `MsRoots::read` and `MsContainer::read_mscmap` return "nothing stored" only when nothing is stored. A file or map that is incomplete or damaged is `Error::InvalidObject`, where it used to be reported as absent or shortened, and a missing first object is no longer an error. `MsRoots::new` returns `MsRoots` directly, since it cannot fail
- Fix: `YubiKey::authenticate` takes the card's replies apart with the TLV parser and refuses any reply that is not exactly the expected field, with `Error::AuthenticationError`. It used to read them at fixed offsets without checking tags or lengths
- `Disposition` is re-exported from `pcsc`, so `YubiKey::disconnect` can be called without depending on that crate, and its documentation says when leaving the card un-reset is safe
- Fix: Slot metadata and device information are parsed strictly: bytes left over after the last field, or a known field of the wrong size, give `Error::ParseError`, where parsing used to stop quietly at the first thing it could not read. The `nom` dependency is dropped
- Fix: `YubiKey::block_puk` gives up with an error after 256 attempts instead of looping for as long as the card keeps answering, and can no longer overflow while varying its guess
- Fix: Changing an item in the device's admin or PIN-protected metadata rebuilds the metadata from its parsed items. Metadata that does not parse is refused and left as it was, where the old code edited it at offsets taken from its own length fields and could write corrupted data back to the device. A tag that occurs twice is reduced to one item
- Fix: RSA 4096 keys can be imported; the import buffer was fixed at 1024 bytes, less than the key's five 256-byte components. Leading zero bytes on key components are ignored instead of making them "too long", and `piv::import_rsa_key` refuses primes whose size does not match the algorithm
- Fix: `YubiKey::set_pin_last_changed` writes the 4-byte timestamp that `YubiKey::config` reads; it wrote 8 bytes, which were then rejected as an invalid size. It is now a method (`yubikey.set_pin_last_changed()`), creates the admin data if none exists, and refuses a time that does not fit in four bytes
- Fix: `YubiKey::fetch_object` and `YubiKey::save_object` return `Error::InvalidObject` for an object ID that is not a PIV object ID, instead of sending the device a request with no object ID in it
- `piv::decrypt_data` is replaced by two functions named for what they return: `piv::rsa_decrypt_raw` (the RSA block with its padding still on) and `piv::key_agreement` (the raw Diffie-Hellman shared secret). Each refuses the other's algorithms, and the documentation spells out what the caller must do with the result
- Fix: Read failures are no longer reported as "nothing there". `Certificate::read` returns `Error::NotFound` for a slot with no certificate (it was `Error::InvalidObject`) and the real error when the slot cannot be read or parsed. `Key::list` returns an error instead of leaving out a slot it could not read. `YubiKey::config` returns an error instead of default values when metadata exists but cannot be read; PIN-protected data that is unreadable because the PIN is not verified is still reported as not available. The `yubikey status` command prints an error line for a slot it cannot read
- Fix: `Certificate::write` with `CertInfo::Gzip` returns `Error::NotSupported` instead of storing an uncompressed certificate labeled as compressed. Reading a certificate that another tool stored gzip-compressed also returns `Error::NotSupported`, where it used to fail as an invalid object
- Fix: `YubiKey::set_pin_retries` returns `Error::RangeError` for a count of zero instead of reporting success without doing anything, and its documentation now says that the device resets the PIN and PUK to factory defaults
- Fix: A PIN or PUK that is not 6 to 8 bytes is refused with `Error::SizeError` before it is sent, so it cannot use up an attempt. This applies to `YubiKey::verify_pin`, `change_pin`, `change_puk` and `unblock_pin`. An empty PIN passed to `verify_pin` no longer acts as a retries query
- Fix: `certificate::yubikey_signer::Signer` verifies every signature the device returns against the public key it was created with, and fails if they do not match. `Certificate::generate_self_signed` therefore no longer writes a certificate that can never verify when the public key does not belong to the slot. `KeyType::VerifyingKey` must now implement `signature::Verifier`
- Fix: `YubiKey::open` no longer returns whichever YubiKey happened to be free when another reader was in use; a busy reader is now an error, because it may hold a second YubiKey. More than one YubiKey gives the new `Error::MultipleYubiKeys` instead of a PC/SC error with no detail. Use `YubiKey::open_by_serial` to choose
- Removed `MgmKey::set_default`, which put the publicly known default management key on a device in one call. Resetting is still possible by spelling it out: `MgmKey::get_default(&yubikey)?.set_manual(&mut yubikey, false)`
- Fix: `YubiKey::get_pin_retries` reads the count from the PIN's metadata. It no longer re-selects the PIV application, which silently dropped PIN verification and management key authentication
- `piv::generate` and the key import functions take a new `piv::ExistingKey` argument. With `ExistingKey::Keep` a slot that already holds a private key is left untouched and the call fails with the new `Error::SlotOccupied`; `ExistingKey::Replace` gives the previous behavior of destroying the key that was there
- Removed 3DES. `MgmAlgorithmId::ThreeDes` is gone and a device whose management key is 3DES is reported as `Error::NotSupported`; switch it to AES with another tool first. A 24-byte key passed to `MgmKey::from_bytes` is now AES-192, so `MgmKey::from_bytes_for` is removed. `YubiKey::get_auth_challenge` and `verify_auth_response` take the AES algorithm and use 16-byte blocks. The `des` dependency is dropped
- Removed the PIN-derived management key (`MgmKey::get_derived`, PBKDF2-HMAC-SHA1) and the `pbkdf2` and `sha1` dependencies. `MgmType::Derived` is still reported by `Config` so such a device can be recognized
- Removed 1024-bit RSA: `piv::AlgorithmId::Rsa1024` and `yubikey_signer::Rsa1024`. A slot holding such a key is reported as `Error::NotSupported`, and an RSA public key from the device must be 2048 to 4096 bits
- Firmware older than 5.7 is no longer supported. Opening such a YubiKey fails with the new `Error::UnsupportedFirmware`; `Version::MIN_SUPPORTED` and `Version::is_supported` expose the rule. Removed with it: the YubiKey 4 serial number path, the ROCA key generation override (`Setting`, `SettingSource`, the `/etc/yubico/yubikeypiv.conf` file and the `YUBIKEY_PIV_Enable_Unsafe_Keygen_ROCA` environment variable), and the assumption that a device without slot metadata uses a 3DES management key. `MgmKey::get_default`, `generate_for` and `from_bytes_for` now always use AES-192
- Fix: Ed25519 signatures made through `certificate::yubikey_signer` are now over the message itself instead of its SHA-512 hash, so self-signed Ed25519 certificates verify with standard tools (RFC 8410). Experimental until confirmed on a YubiKey with firmware 5.7 or newer. Certificates written by earlier versions of this fork carry the old non-standard signature and must be regenerated
- Fix: Signing or decryption input of exactly 255 bytes is no longer rejected with `Error::SizeError`, and Ed25519 messages up to 3062 bytes are accepted (the limit was about 1000)
- Fix: The PIN is no longer kept in memory after `YubiKey::verify_pin` or `YubiKey::change_pin`. The `CachedPin` type is removed, and `YubiKey::reconnect` no longer re-verifies the PIN on its own; call `verify_pin` again after reconnecting
- Fix: Each PIV transaction first checks that the PIV application is still selected and selects it again if another program sharing the card has switched applications, so commands (including PIN verification) are not sent to a different application. Signing and decryption skip the check so PIN-always keys keep working. `mgm::Manager` selects the management application for every operation and reads and writes configuration in a single transaction. `YubiKey::deauthenticate` returns to the PIV application
- Fix: `MgmKey::set_protected` reads the PIN-protected data before changing the management key and fails without changing it if that read fails (for example when the PIN is not verified), instead of overwriting the protected data with only the new key. `YubiKey::block_puk` no longer overwrites admin data it could not read
- Fix: Reading a data object without the required authentication returns `Error::AuthenticationError` instead of `Error::GenericError`
- Fix: Management slots (PIN, PUK, management key) no longer alias the Key Management (9d) and Retired 3 certificate objects. `piv::SLOTS` now lists the 25 key slots only, and certificate, key generation, import, attestation, signing and decryption calls return `Error::ArgumentError` for a management slot

### Added

- `yubikey::certificate::SelfSigned`
- `yubikey::Error::CertificateBuilder`
- `yubikey::MgmAlgorithmId`
- `yubikey::mgm`:
  - `MgmKey::generate_for`
  - `MgmKey::get_default`
  - `impl AsRef<[u8]> for MgmKey`

### Changed

- MSRV is now 1.81.
- Migrated the public API to the following (pre-release) dependencies:
  - `der 0.8.0-rc.1`
  - `ecdsa 0.17.0-pre.9`
  - `p256 0.14.0-pre.2`
  - `p384 0.14.0-pre.2`
  - `rsa 0.10.0-pre.3`
  - `sha2 0.11.0-pre.4`
  - `x509-cert 0.3.0-pre.0`
- `yubikey::mgm`:
  - `MgmKey::generate` now takes a `rand::TryCryptoRng` argument.
  - `MgmKey::generate` now requires the caller to specify the key algorithm via
    an `MgmAlgorithmId` parameter.
    - Use `MgmKey::generate_for` if you want to generate a key using the
      preferred algorithm for a given Yubikey's firmware version.
  - `MgmKey::from_bytes` now takes an `Option<MgmAlgorithmId>` argument. With
    3DES removed (see Fork Changes above) the key length alone identifies the
    algorithm, so `None` works for every key.
- `yubikey::piv`:
  - `ManagementAlgorithmId` has been renamed to `SlotAlgorithmId`, and its
    `ThreeDes` variant has been replaced by `SlotAlgorithmId::Management`
    containing a `yubikey::MgmAlgorithmId` (AES only; a slot reporting 3DES is
    `Error::NotSupported`).
- Metadata command returns `Error:NotFound` instead of `Error::GenericError` when the object doesn't exist ([#558]).

### Removed

- `yubikey::mgm`:
  - `MgmKey::new` (use `MgmKey::from_bytes` instead; 3DES keys themselves are
    no longer supported, see Fork Changes above).
  - `impl AsRef<[u8; DES_LEN_3DES]> for MgmKey` (use
    `impl AsRef<[u8]> for MgmKey` instead).
  - `impl Default for MgmKey` (use `MgmKey::get_default` instead).
  - `impl TryFrom<&[u8]> for MgmKey` (use `MgmKey::from_bytes` instead).

## 0.8.0 (2023-08-15)

### Added

- `impl Debug for {Context, YubiKey}` ([#457])
- `YubiKey::disconnect` ([#462])
- `Error::AppletNotFound` ([#476])

### Changed

- `Reader::open` now returns `Error::AppletNotFound` instead of `Error::Generic`
  if the PIV applet is not present on the device. This is returned by non-PIV
  virtual smart cards like Windows Hello for Business, as well as some smart
  card readers when no card is present.
- `Reader::open` now avoids resetting the card if an error occurs (equivalent to
  calling `YubiKey::disconnect(pcsc::Disposition::LeaveCard)` if `Reader::open`
  succeeds).
- Raise minimum `pcsc` version to 2.3.1 and remove workaround ([#478])
- Bump asymmetric crypto dependencies; MSRV 1.65 ([#490])
  - `elliptic-curve` v0.13
  - `k256` v0.13
  - `p256` v0.13
  - `p384` v0.13
  - `pbkdf2` v0.12
  - `rsa` v0.9 ([#502])
  - `signature` v2
- Use `x509-cert` certificate builder ([#495])
- Make `RsaKeyData::new` fallible ([#517])

### Fixed

- `StatusWords::code` now returns the correct code (including embedded `tries`
  count) for `StatusWords::VerifyFailError`. Previously the returned code lost
  information and was not round-trip compatible with `StatusWords::from(u16)`.
- Parsing of serial numbers ([#466])
- Make `YubiKey::open()` more robust ([#504])

[#457]: https://github.com/iqlusioninc/yubikey.rs/pull/457
[#462]: https://github.com/iqlusioninc/yubikey.rs/pull/462
[#466]: https://github.com/iqlusioninc/yubikey.rs/pull/466
[#476]: https://github.com/iqlusioninc/yubikey.rs/pull/476
[#478]: https://github.com/iqlusioninc/yubikey.rs/pull/478
[#490]: https://github.com/iqlusioninc/yubikey.rs/pull/490
[#495]: https://github.com/iqlusioninc/yubikey.rs/pull/495
[#502]: https://github.com/iqlusioninc/yubikey.rs/pull/502
[#504]: https://github.com/iqlusioninc/yubikey.rs/pull/504
[#517]: https://github.com/iqlusioninc/yubikey.rs/pull/517

## 0.7.0 (2022-11-14)

### Added

- Display inner PC/SC errors ([#420])
- Support for metadata command ([#371])
- Better `certificate::Serial` inspection ([#437])

### Changed

- MSRV 1.60.0 ([#423])
- Bump `rsa` to v0.7.1 ([#440])
- Switch from `lazy_static` to `once_cell` ([#442])
- Switch from `subtle-encoding` to `base16ct` ([#443])

### Fixed

- Use `chrono` v0.4.23 or newer ([#436])
- `Certificate::issuer` was returning the subject instead ([#437])

[#371]: https://github.com/iqlusioninc/yubikey.rs/pull/371
[#420]: https://github.com/iqlusioninc/yubikey.rs/pull/420
[#423]: https://github.com/iqlusioninc/yubikey.rs/pull/423
[#436]: https://github.com/iqlusioninc/yubikey.rs/pull/436
[#437]: https://github.com/iqlusioninc/yubikey.rs/pull/437
[#440]: https://github.com/iqlusioninc/yubikey.rs/pull/440
[#442]: https://github.com/iqlusioninc/yubikey.rs/pull/442
[#443]: https://github.com/iqlusioninc/yubikey.rs/pull/443

## 0.6.0 (2022-08-10)

### Changed

- 2021 edition upgrade ([#343])
- RustCrypto crate upgrades; MSRV 1.57 ([#378])
  - `des` v0.8
  - `elliptic-curve` v0.12
  - `hmac` v0.12
  - `num-bigint-dig` v0.8
  - `pbkdf2` v0.11
  - `p256` v0.11
  - `p384` v0.11
  - `rsa` v0.6
  - `sha1` v0.10 (replacing `sha-1`)
  - `sha2` v0.10
- Bump `uuid` to v1.0 ([#376])
- Bump `der-parser` to v8.0 ([#402])
- Bump `x509-parser` to v0.14 ([#402])

[#343]: https://github.com/iqlusioninc/yubikey.rs/pull/343
[#376]: https://github.com/iqlusioninc/yubikey.rs/pull/376
[#378]: https://github.com/iqlusioninc/yubikey.rs/pull/378
[#402]: https://github.com/iqlusioninc/yubikey.rs/pull/402

## 0.5.0 (2021-11-21)

### Changed

- Update `rsa` dependency to 0.5 ([#315])
- Update `pbkdf2` dependency to 0.9 ([#315])
- Update `x509-parser` dependency to 0.12 ([#315], [#322])
- Update `nom` to v7.0 ([#322])

[#315]: https://github.com/iqlusioninc/yubikey.rs/pull/315
[#322]: https://github.com/iqlusioninc/yubikey.rs/pull/322

## 0.4.2 (2021-07-13)

### Added

- Make `yubikey::Buffer` a pub type ([#290])

### Changed

- Have `YubiKey::block_puk` take `&mut self` as argument ([#289])

[#289]: https://github.com/iqlusioninc/yubikey.rs/pull/289
[#290]: https://github.com/iqlusioninc/yubikey.rs/pull/290

## 0.4.1 (2021-07-12)

### Changed

- Rename `SettingValue` to `Setting` ([#286])
- Rename `Ccc` to `CccId` ([#287])

[#286]: https://github.com/iqlusioninc/yubikey.rs/pull/286
[#287]: https://github.com/iqlusioninc/yubikey.rs/pull/287

## 0.4.0 (2021-07-12) [YANKED]

### Added

- `Result` alias ([#271])

### Changed

- Renamed crate from `yubikey-piv` => `yubikey` ([#267])
- Renamed the following:
  - `APDU` => `Apdu` ([#269])
  - `CCC` => `Ccc` ([#269])
  - `CHUID` => `ChuId` ([#269])
  - `Ccc::cccid` => `Ccc::card_id` ([#270])
  - `key` => `piv` ([#277])
  - `readers` => `reader` ([#278])
  - `readers::Readers` => `reader::Context` ([#278])
- Bumped the following dependencies:
  - `rsa` => v0.4 ([#246])
  - `des` => v0.7 ([#251])
  - `elliptic-curve` => v0.10 ([#268])
  - `hmac` => v0.11 ([#251])
  - `pbkdf2` => v0.8 ([#251])
  - `p256` => v0.9 ([#268])
  - `p384` => v0.8 ([#268])
- MSRV 1.51+ ([#268])
- Flatten API ([#274])
- Replace `getrandom` with `rand_core` ([#276])

### Fixed

- Potential local DoS in TLV parser ([#279])

[#246]: https://github.com/iqlusioninc/yubikey.rs/pull/246
[#251]: https://github.com/iqlusioninc/yubikey.rs/pull/251
[#267]: https://github.com/iqlusioninc/yubikey.rs/pull/267
[#268]: https://github.com/iqlusioninc/yubikey.rs/pull/268
[#269]: https://github.com/iqlusioninc/yubikey.rs/pull/269
[#270]: https://github.com/iqlusioninc/yubikey.rs/pull/270
[#271]: https://github.com/iqlusioninc/yubikey.rs/pull/271
[#274]: https://github.com/iqlusioninc/yubikey.rs/pull/274
[#276]: https://github.com/iqlusioninc/yubikey.rs/pull/276
[#277]: https://github.com/iqlusioninc/yubikey.rs/pull/277
[#278]: https://github.com/iqlusioninc/yubikey.rs/pull/278
[#279]: https://github.com/iqlusioninc/yubikey.rs/pull/279

## yubikey-piv 0.3.0 (2021-03-22)

### Added

- Typed structs for PIN-protected and admin metadata ([#223])
- `MgmKey::set_default`/`MgmKey::set_manual` methods ([#224])

### Changed

- Have `Transaction::set_mgm_key` take touch requirement as bool ([#224])

### Removed

- `MgmKey::set` method ([#224])

[#223]: https://github.com/iqlusioninc/yubikey.rs/pull/223
[#224]: https://github.com/iqlusioninc/yubikey.rs/pull/224

## yubikey-piv 0.2.0 (2021-01-30)

### Changed

- Bump `der-parser` to v5.0 ([#194])
- Improve self-signed certificates ([#207])
- Bump `x509-parser` to v0.9 ([#208])
- Bump elliptic-curve to 0.8. Also requires bumping p256 and p384 ([#208])
- Bump MSRV to 1.46+ ([#208])
- Bump `pbkdf2` dependency to v0.7 ([#219])

[#194]: https://github.com/iqlusioninc/yubikey.rs/pull/194
[#207]: https://github.com/iqlusioninc/yubikey.rs/pull/207
[#208]: https://github.com/iqlusioninc/yubikey.rs/pull/208
[#219]: https://github.com/iqlusioninc/yubikey.rs/pull/219

## yubikey-piv 0.1.0 (2020-10-19)

### Added

- `Certificate::generate_self_signed` ([#80])
- `YubiKey::open_by_serial` ([#69])
- CCCID/CHUID tests and cleanups ([#65])
- Test `Config::get` ([#64])
- Test `Key::list` ([#61])
- Test `YubiKey::verify_pin` ([#60])

### Changed

- Bump `crypto-mac`, `des`, `hmac`, `pbkdf2` ([#177])
- Bump `p256` to v0.5; `p384` to v0.4; MSRV 1.44+ ([#175])
- Refactor key import function ([#128])
- Extract `ChangeRefAction` enum ([#82])
- TLV extraction ([#73])
- Rename `container` to `mscmap` ([#68])
- Finish eliminating `consts` module ([#67])
- Move `sign`/`decrypt`/`import`/`attest` to the `key` module ([#62])

### Fixed

- `pcsc::Error::NoReadersAvailable` -> `Error::NotFound` in `YubiKey::open*` ([#88])

### Removed

- YubiKey NEO support ([#63])

[#177]: https://github.com/iqlusioninc/yubikey.rs/pull/177
[#175]: https://github.com/iqlusioninc/yubikey.rs/pull/175
[#128]: https://github.com/iqlusioninc/yubikey.rs/pull/128
[#82]: https://github.com/iqlusioninc/yubikey.rs/pull/82
[#73]: https://github.com/iqlusioninc/yubikey.rs/pull/73
[#88]: https://github.com/iqlusioninc/yubikey.rs/pull/88
[#80]: https://github.com/iqlusioninc/yubikey.rs/pull/80
[#69]: https://github.com/iqlusioninc/yubikey.rs/pull/69
[#68]: https://github.com/iqlusioninc/yubikey.rs/pull/68
[#67]: https://github.com/iqlusioninc/yubikey.rs/pull/67
[#65]: https://github.com/iqlusioninc/yubikey.rs/pull/65
[#64]: https://github.com/iqlusioninc/yubikey.rs/pull/64
[#63]: https://github.com/iqlusioninc/yubikey.rs/pull/63
[#62]: https://github.com/iqlusioninc/yubikey.rs/pull/62
[#61]: https://github.com/iqlusioninc/yubikey.rs/pull/61
[#60]: https://github.com/iqlusioninc/yubikey.rs/pull/60

## yubikey-piv 0.0.3 (2019-12-02)

### Added

- Initial `Readers` enumerator for detecting YubiKeys ([#51])
- Certificate parsing ([#45])

### Changed

- Use `Reader` to connect to `YubiKey` ([#51])
- Convert `SlotId` and `AlgorithmId` into enums ([#44])
- Use `secrecy` crate for storing `CachedPin` ([#43])
- Change `CHUID` struct to hold complete CHUID value ([#42])
- Eliminate all usages of `unsafe` ([#37], [#39])
- Make anonymous CHUID struct public ([#36])
- Have `sign_data` and `decrypt_data` return a `Buffer` ([#34])
- `Ins` (APDU instruction codes) enum ([#33])
- Factor `Response` into `apdu` module; improved debugging ([#32])

[#51]: https://github.com/iqlusioninc/yubikey.rs/pull/51
[#45]: https://github.com/iqlusioninc/yubikey.rs/pull/45
[#44]: https://github.com/iqlusioninc/yubikey.rs/pull/44
[#43]: https://github.com/iqlusioninc/yubikey.rs/pull/43
[#42]: https://github.com/iqlusioninc/yubikey.rs/pull/42
[#39]: https://github.com/iqlusioninc/yubikey.rs/pull/39
[#37]: https://github.com/iqlusioninc/yubikey.rs/pull/37
[#36]: https://github.com/iqlusioninc/yubikey.rs/pull/36
[#34]: https://github.com/iqlusioninc/yubikey.rs/pull/34
[#33]: https://github.com/iqlusioninc/yubikey.rs/pull/33
[#32]: https://github.com/iqlusioninc/yubikey.rs/pull/32

## yubikey-piv 0.0.2 (2019-11-25)

### Added

- `untested` Cargo feature to mark untested functionality ([#30])
- Initial connect test and docs ([#19])
- Clean up APDU construction with builder API ([#15])

### Changed

- Rewrite translated code to use the `pcsc` crate ([#17])
- Rename ErrorKind to Error ([#13])
- Use `des` crate for 3DES operations ([#10])
- Replace `PKCS5_PBKDF2_HMAC_SHA1` with `pbkdf2` et al crates ([#9])
- Replace `RAND_bytes` with `getrandom` crate ([#8])
- Use `log` crate for logging ([#7])
- Replace `ErrorKind::Ok` with `Result` ([#6])

[#30]: https://github.com/iqlusioninc/yubikey.rs/pull/30
[#19]: https://github.com/iqlusioninc/yubikey.rs/pull/19
[#17]: https://github.com/iqlusioninc/yubikey.rs/pull/17
[#15]: https://github.com/iqlusioninc/yubikey.rs/pull/15
[#13]: https://github.com/iqlusioninc/yubikey.rs/pull/13
[#10]: https://github.com/iqlusioninc/yubikey.rs/pull/10
[#9]: https://github.com/iqlusioninc/yubikey.rs/pull/9
[#8]: https://github.com/iqlusioninc/yubikey.rs/pull/8
[#7]: https://github.com/iqlusioninc/yubikey.rs/pull/7
[#6]: https://github.com/iqlusioninc/yubikey.rs/pull/6

## yubikey-piv 0.0.1 (2019-11-18)

- Initial release
