//! List detected readers

use crate::terminal::STDOUT;
use clap::Parser;
use std::{
    io::{self, Write},
    process::exit,
};
use termcolor::{ColorSpec, StandardStreamLock, WriteColor};
use yubikey::Context;

/// The `readers` subcommand
#[derive(Debug, Parser)]
pub struct ReadersCmd {}

impl ReadersCmd {
    /// Run the `readers` subcommand
    pub fn run(&self) {
        let mut readers = Context::open().unwrap_or_else(|e| {
            status_err!("couldn't open PC/SC context: {}", e);
            exit(1);
        });

        let readers_iter = readers.iter().unwrap_or_else(|e| {
            status_err!("couldn't enumerate PC/SC readers: {}", e);
            exit(1);
        });

        if readers_iter.len() == 0 {
            status_err!("no readers detected!");
            exit(1);
        }

        let mut s = STDOUT.lock();
        s.reset().unwrap();

        // Every reader is listed. One that cannot be used says why (no
        // YubiKey in it, in use by another program, unsupported firmware)
        // instead of being left out.
        for (i, reader) in readers_iter.enumerate() {
            let name = reader.name();
            let detail = match reader.open() {
                Ok(yubikey) => format!("serial: {}", yubikey.serial()),
                Err(e) => format!("not usable: {e}"),
            };

            self.print_reader(&mut s, i + 1, &name, &detail).unwrap();
        }
    }

    /// Print a reader
    fn print_reader(
        &self,
        stream: &mut StandardStreamLock<'_>,
        index: usize,
        name: &str,
        detail: &str,
    ) -> io::Result<()> {
        stream.set_color(ColorSpec::new().set_bold(true))?;
        write!(stream, "{:>3}:", index)?;
        stream.reset()?;
        writeln!(stream, " {} ({})", name, detail)?;
        stream.flush()?;
        Ok(())
    }
}
