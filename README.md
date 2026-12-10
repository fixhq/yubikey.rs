<img src="https://raw.githubusercontent.com/iqlusioninc/yubikey.rs/main/img/logo.png" width="150" height="110">

# yubikey.rs

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
[![Safety Dance][safety-image]][safety-link]
[![Dependency Status][deps-image]][deps-link]
[![2-Clause BSD Licensed][license-image]][license-link]
![MSRV][msrv-image]

Pure Rust cross-platform host-side driver for [YubiKey] devices from [Yubico]
with support for public-key encryption and digital signatures using the
[Personal Identity Verification (PIV)][PIV] application.

Uses the Personal Computer/Smart Card ([PC/SC]) interface with cross-platform
access provided by the [`pcsc` crate].

[Documentation][docs-link]

## About

YubiKeys are versatile devices and through their PIV support, you can use them
to store a number of RSA (1024/2048/3072/4096) and ECC (NIST P-256/P-384) private keys
with configurable access control policies. Both the signing (RSASSA/ECDSA) and
encryption (PKCS#1v1.5/ECIES) use cases are supported for either key type.

See [Yubico's guide to PIV-enabled YubiKeys][yk-guide] for more information
on which devices support PIV and the available functionality.

If you've been wanting to use Rust to sign and/or encrypt data using a
private key generated and stored on a YubiKey (with option PIN-based access),
this is the crate you've been after!

Note that while this project started as a fork of a [Yubico] project,
this fork is **NOT** an official Yubico project and is in no way supported or
endorsed by Yubico.

## Features

### Personal Identity Verification (PIV)

[PIV] is a [NIST] standard for both _signing_ and _encryption_
using SmartCards and SmartCard-based hardware tokens like YubiKeys.

PIV-related functionality can be found in the [`piv`] module.

This library natively implements the protocol used to manage and
utilize PIV encryption and signing keys which can be generated, imported,
and stored on YubiKey devices.

See [Yubico's guide to PIV-enabled YubiKeys][yk-guide] for more information
on which devices support PIV and the available functionality.

### Supported Algorithms

- **Management key authentication**: `AES-128`, `AES-192`, `AES-256`
- **Signatures**:
  - RSASSA-PKCS#1v1.5: `RSA2048`, `RSA3072`, `RSA4096`
  - ECDSA: `ECCP256`, `ECCP384` (NIST curves: P-256, P-384)
  - Ed25519 (experimental)
- **Decryption and key agreement** (behind the `untested` feature):
  - RSA: `RSA2048`, `RSA3072`, `RSA4096`. Only the raw RSA operation: the
    result still carries its padding, which the caller has to remove.
  - Diffie-Hellman: `ECCP256`, `ECCP384`, X25519. The result is the raw
    shared secret, to be put through a key derivation function.
- **Key generation**: all of the above key types.

NOTE:

- RSASSA-PSS signatures and RSA-OAEP encryption may be supportable (TBD)
- Everything above is available on every supported firmware; see
  [Supported YubiKeys](#supported-yubikeys).
- 3DES management keys and 1024-bit RSA keys are deliberately not supported.
  A YubiKey whose management key is still 3DES must be switched to AES with
  another tool (for example `ykman piv access change-management-key`) before
  this library can manage it; signing with its keys works regardless.

## Minimum Supported Rust Version

Rust **1.100** or newer.

## Supported YubiKeys

YubiKey firmware cannot be upgraded, so support is defined by firmware version
rather than by model. This library requires firmware **5.7 or newer** on a
[YubiKey 5] series device; Nano and USB-C variants follow their firmware
version. The version is shown by `yubikey status` and returned by
`YubiKey::version`.

| Firmware                             | First shipped | Status        | What to expect                                                                                                |
| ------------------------------------ | ------------- | ------------- | ------------------------------------------------------------------------------------------------------------- |
| 5.8                                  | July 2026     | Supported     | Current firmware.                                                                                             |
| 5.7                                  | May 2024      | Supported     | First firmware with `RSA3072`, `RSA4096`, Ed25519 and X25519, and with AES-192 as the default management key. |
| 5.6 and older, including 4.x and NEO |               | Not supported | The device is refused when it is opened, with `Error::UnsupportedFirmware`.                                   |

"First shipped" is when the firmware became available, taken from Yubico's
announcements.

Older firmware is refused rather than half-supported: it depends on 3DES for the
management key, lacks the newer algorithms, and has no fix for the ECDSA side
channel described in Yubico advisory YSA-2024-03. Support for an older line can
be added if there is a need for it and a device to test on.

A firmware major version newer than 5 is also refused until support for it has
been added.

### Experimental features

The following have not yet been confirmed on a physical YubiKey and should be
treated as experimental:

- Ed25519 signing, including self-signed Ed25519 certificates.
- Selecting the PIV application again after another program sharing the
  YubiKey has selected a different one.
- Refusing to replace a key that is already in a slot
  (`piv::ExistingKey::Keep`), which depends on how the device reports an
  empty slot.
- The strict parsing of slot metadata and of the device's replies during
  management key authentication. A reply of a shape this library does not
  expect is an error, so a difference in a real device would show up as a
  failure, not as wrong behavior.
- Everything behind the `untested` cargo feature (see Status below).

All of these are covered by tests against a scripted card, which check the
library's side of each exchange. Running the hardware tests (see Testing) on
firmware 5.7 or newer is what confirms the device's side.

## Supported Operating Systems

- Linux
- macOS
- Windows

## Security Warning

No security audits of this crate have ever been performed. Presently it is in
an experimental stage and may still contain high-severity issues.

USE AT YOUR OWN RISK!

## Status

Functionality which has been successfully tested is available by default.

Any functionality which is gated on the `untested` feature has not been
properly tested and is not known to function correctly.

Please see the [`untested` functionality tracking issue] for current status.
We would appreciate any help testing this functionality and removing the
`untested` gating as well as writing more automated tests.

## Testing

Most of the library is covered by tests that need no hardware. They include
exchanges replayed against a scripted card and randomized input for every
parser.

```shell
make test
```

That runs `cargo test --workspace --all-features`.

The linters are run with:

```shell
make check
```

That runs what CI runs: the formatting check, clippy for both feature sets,
the documentation build, the license and source policy, and the advisory
audit. The last two need `cargo-deny` and `cargo-audit` installed.

The tests that talk to a real YubiKey are marked `#[ignore]`, so that the
default run passes in CI. To run them you need one supported YubiKey
(firmware 5.7 or newer) connected, in its default state: default PIN, PUK and
management key.

**They change the key.** They generate keys and write certificates in retired
slot 1 (`82`), replacing what is there, and they change the management key
and set it back to the default. Use a key you can afford to reset.

```shell
make test-yubikey
```

That runs `cargo test --all-features -- --ignored`. Leave out
`--all-features` to skip the tests for functionality behind the
`untested` feature. If more than one YubiKey is attached, set
`YUBIKEY_SERIAL` to the serial number of the one to use.

This crate makes extensive use of the `log` facade to provide detailed
information about what is happening. If you'd like to print this logging
information while running the tests, set the `RUST_LOG` environment variable
to a relevant loglevel (e.g. `error`, `warn`, `info`, `debug`, `trace`):

```shell
RUST_LOG=info cargo test --all-features -- --ignored
```

The `trace` level shows every message exchanged with the card, the
Application Protocol Data Unit (APDU) messages. Their headers are shown, but
their data never is: it can hold a PIN, a management key or key material, so
only its length is logged.

```text
running 1 test
[INFO  yubikey::yubikey] connected to reader: Yubico YubiKey OTP+FIDO+CCID
[TRACE yubikey::apdu] >>> Apdu { cla: 0, ins: SelectApplication, p1: 4, p2: 0, data: <5 bytes redacted> }
[TRACE yubikey::transaction] >>> 10 byte APDU
[TRACE yubikey::apdu] <<< Response { status_words: Success, data: <19 bytes redacted> }
[TRACE yubikey::apdu] >>> Apdu { cla: 0, ins: GetVersion, p1: 0, p2: 0, data: <0 bytes redacted> }
[TRACE yubikey::transaction] >>> 5 byte APDU
[TRACE yubikey::apdu] <<< Response { status_words: Success, data: <3 bytes redacted> }
[TRACE yubikey::apdu] >>> Apdu { cla: 0, ins: GetSerial, p1: 0, p2: 0, data: <0 bytes redacted> }
[TRACE yubikey::transaction] >>> 5 byte APDU
[TRACE yubikey::apdu] <<< Response { status_words: Success, data: <4 bytes redacted> }
test connect ... ok
```

APDU messages labeled `>>>` are being sent to the YubiKey's internal SmartCard,
and ones labeled `<<<` are the responses.

## History

This library is a Rust translation of the [yubico-piv-tool] utility by
Yubico, which was originally written in C. It was mechanically translated
from C into Rust using [Corrode], and then subsequently heavily
refactored into safer, more idiomatic Rust.

For more information on [yubico-piv-tool] and background information on how
the YubiKey implementation of PIV works in general, see the
[Yubico PIV Tool Command Line Guide][piv-tool-guide].

## ⚠️ Security Warning

No security audits of this crate have ever been performed.

## Code of Conduct

We abide by the [Contributor Covenant][cc-md] and ask that you do as well.

For more information, please see [CODE_OF_CONDUCT.md][cc-md].

## License

**yubikey.rs** is a fork of and originally a mechanical translation from
Yubico's [yubico-piv-tool], a C library/CLI program. The original library
was licensed under a [2-Clause BSD License][BSDL], which this library inherits
as a derived work.

Copyright (c) 2014-2025 Yubico AB, Tony Arcieri
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

- Redistributions of source code must retain the above copyright
  notice, this list of conditions and the following disclaimer.

- Redistributions in binary form must reproduce the above
  copyright notice, this list of conditions and the following
  disclaimer in the documentation and/or other materials provided
  with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you shall be licensed under the
[2-Clause BSD License][BSDL] as shown above, without any additional terms
or conditions.

[//]: # "badges"
[crate-image]: https://img.shields.io/crates/v/yubikey?logo=rust
[crate-link]: https://crates.io/crates/yubikey
[docs-image]: https://docs.rs/yubikey/badge.svg
[docs-link]: https://docs.rs/yubikey/
[license-image]: https://img.shields.io/badge/license-BSD-blue.svg
[license-link]: https://github.com/fixhq/yubikey.rs/blob/main/COPYING
[msrv-image]: https://img.shields.io/badge/rustc-1.100+-blue.svg
[safety-image]: https://img.shields.io/badge/unsafe-forbidden-success.svg
[safety-link]: https://github.com/rust-secure-code/safety-dance/
[build-image]: https://github.com/fixhq/yubikey.rs/actions/workflows/ci.yml/badge.svg
[build-link]: https://github.com/fixhq/yubikey.rs/actions
[deps-image]: https://deps.rs/repo/github/fixhq/yubikey.rs/status.svg
[deps-link]: https://deps.rs/repo/github/fixhq/yubikey.rs
[//]: # "general links"
[YubiKey]: https://www.yubico.com/products/yubikey-hardware/
[Yubico]: https://www.yubico.com/
[PIV]: https://piv.idmanagement.gov/
[NIST]: https://www.nist.gov/
[PC/SC]: https://en.wikipedia.org/wiki/PC/SC
[`pcsc` crate]: https://github.com/bluetech/pcsc-rust
[yk-guide]: https://developers.yubico.com/PIV/Introduction/YubiKey_and_PIV.html
[YubiKey 4]: https://support.yubico.com/support/solutions/articles/15000006486-yubikey-4
[YubiKey 5]: https://www.yubico.com/products/yubikey-5-overview/
[yubico-piv-tool]: https://github.com/Yubico/yubico-piv-tool/
[piv-tool-guide]: https://docs.yubico.com/software/yubikey/tools/pivtool/Introduction.html
[Corrode]: https://github.com/jameysharp/corrode
[cc-web]: https://contributor-covenant.org/
[cc-md]: https://github.com/fixhq/yubikey.rs/blob/main/CODE_OF_CONDUCT.md
[BSDL]: https://opensource.org/licenses/BSD-2-Clause
[`untested` functionality tracking issue]: https://github.com/iqlusioninc/yubikey.rs/issues/280
[//]: # "github issues"
[#18]: https://github.com/iqlusioninc/yubikey.rs/issues/18
[#20]: https://github.com/iqlusioninc/yubikey.rs/issues/20
[#21]: https://github.com/iqlusioninc/yubikey.rs/issues/21
[#22]: https://github.com/iqlusioninc/yubikey.rs/issues/22
[#23]: https://github.com/iqlusioninc/yubikey.rs/issues/23
[#24]: https://github.com/iqlusioninc/yubikey.rs/issues/24
[#25]: https://github.com/iqlusioninc/yubikey.rs/issues/25
[#26]: https://github.com/iqlusioninc/yubikey.rs/issues/26
[#27]: https://github.com/iqlusioninc/yubikey.rs/issues/27
[#28]: https://github.com/iqlusioninc/yubikey.rs/issues/28
