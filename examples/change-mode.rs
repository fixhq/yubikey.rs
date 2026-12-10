//! Enables the YubiHSM Auth applet over USB using the management applet.

#![cfg(feature = "untested")]

use yubikey::{YubiKey, mgm};

fn main() {
    let yubikey = YubiKey::open().unwrap();

    let mut mgmt = mgm::Manager::new(yubikey).unwrap();
    mgmt.enable_yubihsm().unwrap();
}
