//! YubiKey Configuration Values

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
    Error, Result,
    consts::{
        TAG_ADMIN_FLAGS_1, TAG_ADMIN_SALT, TAG_ADMIN_TIMESTAMP, TAG_PROTECTED_FLAGS_1,
        TAG_PROTECTED_MGM,
    },
    metadata::{AdminData, ProtectedData},
    mgm::{ADMIN_FLAGS_1_PROTECTED_MGM, MgmType},
    yubikey::{ADMIN_FLAGS_1_PUK_BLOCKED, YubiKey},
};
use log::error;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CB_ADMIN_TIMESTAMP: usize = 0x04;
const PROTECTED_FLAGS_1_PUK_NOBLOCK: u8 = 0x01;

/// YubiKey configuration.
#[derive(Copy, Clone, Debug)]
pub struct Config {
    /// PIN-protected data exists and could be read. This is `false` when the
    /// PIN has not been verified, because the data cannot be read then.
    pub protected_data_available: bool,

    /// PUK blocked
    pub puk_blocked: bool,

    /// No block on upgrade
    pub puk_noblock_on_upgrade: bool,

    /// PIN last changed
    pub pin_last_changed: Option<SystemTime>,

    /// MGM type
    pub mgm_type: MgmType,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            protected_data_available: false,
            puk_blocked: false,
            puk_noblock_on_upgrade: false,
            pin_last_changed: None,
            mgm_type: MgmType::Manual,
        }
    }
}

impl Config {
    /// Get YubiKey config.
    ///
    /// Data that does not exist yields the defaults. Data that exists but
    /// cannot be read or parsed is an error: reporting defaults then would
    /// misstate how the device is set up.
    pub(crate) fn get(yubikey: &mut YubiKey) -> Result<Config> {
        let txn = yubikey.begin_transaction()?;

        let admin_data = AdminData::read_or_empty(&txn)?;

        let protected_data = match ProtectedData::read_or_empty(&txn) {
            Ok(protected_data) => Some(protected_data),
            // PIN-protected data cannot be read until the PIN is verified.
            // That is an expected state, reported as "not available".
            Err(Error::AuthenticationError) => None,
            Err(e) => return Err(e),
        };

        Ok(Self::from_metadata(&admin_data, protected_data.as_ref()))
    }

    /// Derive the configuration from the device's metadata.
    ///
    /// `protected_data` is `None` when the PIN-protected data could not be
    /// read because the PIN is not verified.
    pub(crate) fn from_metadata(
        admin_data: &AdminData,
        protected_data: Option<&ProtectedData>,
    ) -> Config {
        let mut config = Self::default();

        if let Ok(item) = admin_data.get_item(TAG_ADMIN_FLAGS_1) {
            match item.first() {
                None => error!("empty response for admin flags metadata item! ignoring"),
                Some(&flags) => {
                    if flags & ADMIN_FLAGS_1_PUK_BLOCKED != 0 {
                        config.puk_blocked = true;
                    }

                    if flags & ADMIN_FLAGS_1_PROTECTED_MGM != 0 {
                        config.mgm_type = MgmType::Protected;
                    }
                }
            }
        }

        if admin_data.get_item(TAG_ADMIN_SALT).is_ok() {
            if config.mgm_type != MgmType::Manual {
                error!("conflicting types of MGM key administration configured");
            } else {
                config.mgm_type = MgmType::Derived;
            }
        }

        if let Ok(item) = admin_data.get_item(TAG_ADMIN_TIMESTAMP) {
            // Four bytes, little-endian, as yubico-piv-tool stores it (and
            // as `YubiKey::set_pin_last_changed` writes it).
            match <[u8; CB_ADMIN_TIMESTAMP]>::try_from(item) {
                Err(_) => error!("pin timestamp in admin metadata is an invalid size"),
                Ok(bytes) => {
                    let pin_last_changed = u32::from_le_bytes(bytes);

                    if pin_last_changed != 0 {
                        config.pin_last_changed = UNIX_EPOCH
                            .checked_add(Duration::from_secs(u64::from(pin_last_changed)));
                    }
                }
            }
        }

        if let Some(protected_data) = protected_data {
            config.protected_data_available = !protected_data.is_empty();

            if let Ok(item) = protected_data.get_item(TAG_PROTECTED_FLAGS_1) {
                match item.first() {
                    None => {
                        error!("empty response for protected flags metadata item! ignoring")
                    }
                    Some(&flags) => {
                        if flags & PROTECTED_FLAGS_1_PUK_NOBLOCK != 0 {
                            config.puk_noblock_on_upgrade = true;
                        }
                    }
                }
            }

            if protected_data.get_item(TAG_PROTECTED_MGM).is_ok() {
                if config.mgm_type != MgmType::Protected {
                    error!("conflicting MGM key types: protected MGM exists");
                }

                // Always favor protected MGM
                config.mgm_type = MgmType::Protected;
            }
        }

        config
    }
}

#[cfg(test)]
mod tests {
    use super::Config;
    use crate::{
        consts::{TAG_ADMIN_FLAGS_1, TAG_ADMIN_SALT, TAG_ADMIN_TIMESTAMP, TAG_PROTECTED_MGM},
        metadata::{AdminData, ProtectedData},
        mgm::MgmType,
    };
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn no_metadata_gives_defaults() {
        let config = Config::from_metadata(&AdminData::default(), Some(&ProtectedData::default()));

        assert!(!config.protected_data_available);
        assert!(!config.puk_blocked);
        assert!(!config.puk_noblock_on_upgrade);
        assert_eq!(config.pin_last_changed, None);
        assert_eq!(config.mgm_type, MgmType::Manual);
    }

    #[test]
    fn admin_flags_and_timestamp_are_reported() {
        let mut admin_data = AdminData::default();
        admin_data
            .set_item(TAG_ADMIN_FLAGS_1, &[0x01])
            .expect("set flags");
        admin_data
            .set_item(TAG_ADMIN_TIMESTAMP, &1_700_000_000u32.to_le_bytes())
            .expect("set timestamp");

        let config = Config::from_metadata(&admin_data, None);

        assert!(config.puk_blocked);
        assert_eq!(
            config.pin_last_changed,
            Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        );
        assert_eq!(config.mgm_type, MgmType::Manual);
    }

    #[test]
    fn protected_management_key_is_detected_from_the_protected_data() {
        let mut protected_data = ProtectedData::default();
        protected_data
            .set_item(TAG_PROTECTED_MGM, &[0x42; 24])
            .expect("set key");

        let config = Config::from_metadata(&AdminData::default(), Some(&protected_data));

        assert!(config.protected_data_available);
        assert_eq!(config.mgm_type, MgmType::Protected);
    }

    /// Without the PIN the protected data is unreadable; the admin flag still
    /// says a protected key is in use.
    #[test]
    fn unreadable_protected_data_is_reported_as_unavailable() {
        let mut admin_data = AdminData::default();
        admin_data
            .set_item(TAG_ADMIN_FLAGS_1, &[0x02])
            .expect("set flags");

        let config = Config::from_metadata(&admin_data, None);

        assert!(!config.protected_data_available);
        assert_eq!(config.mgm_type, MgmType::Protected);
    }

    #[test]
    fn derived_management_key_is_recognized() {
        let mut admin_data = AdminData::default();
        admin_data
            .set_item(TAG_ADMIN_SALT, &[0x07; 16])
            .expect("set salt");

        let config = Config::from_metadata(&admin_data, None);

        assert_eq!(config.mgm_type, MgmType::Derived);
    }
}
