//! Print device status

use crate::terminal::{STDOUT, print_attr, print_cert_info};
use clap::Parser;
use std::io;
use std::process::exit;
use termcolor::{StandardStreamLock, WriteColor};
use yubikey::{Disposition, YubiKey, piv::*};

// String to use for `None`
const NONE_STR: &str = "<none>";

/// The `status` subcommand
#[derive(Debug, Parser)]
pub struct StatusCmd {}

impl StatusCmd {
    /// Run the `status` subcommand
    pub fn run(&self, mut yk: YubiKey) {
        let mut s = STDOUT.lock();
        s.reset().unwrap();

        self.attr(&mut s, "name", yk.name()).unwrap();
        self.attr(&mut s, "version", yk.version()).unwrap();
        self.attr(&mut s, "serial", yk.serial()).unwrap();

        if let Ok(chuid) = yk.chuid() {
            self.attr(&mut s, "CHUID", chuid).unwrap();
        } else {
            self.attr(&mut s, "CHUID", NONE_STR).unwrap();
        }

        if let Ok(chuid) = yk.cccid() {
            self.attr(&mut s, "CCC", chuid).unwrap();
        } else {
            self.attr(&mut s, "CCC", NONE_STR).unwrap();
        }

        let retries = yk.get_pin_retries().unwrap_or_else(|e| {
            status_err!("couldn't get PIN retries: {}", e);
            exit(1);
        });
        self.attr(&mut s, "PIN retries", retries).unwrap();

        for slot in SLOTS.iter().cloned() {
            print_cert_info(&mut yk, slot, &mut s).unwrap();
        }

        // This command only read public information: no PIN was verified and
        // nothing was authenticated. Leave the card as it is, so that other
        // programs using the key are not reset.
        let _ = yk.disconnect(Disposition::LeaveCard);
    }

    /// Print a status attribute
    fn attr(
        &self,
        stream: &mut StandardStreamLock<'_>,
        name: &str,
        value: impl ToString,
    ) -> io::Result<()> {
        print_attr(stream, name, value)
    }
}
