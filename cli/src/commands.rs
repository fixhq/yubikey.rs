//! Commands of the CLI application

pub mod readers;
pub mod status;

use self::{readers::ReadersCmd, status::StatusCmd};
use crate::terminal;
use clap::Parser;
use std::{env, process::exit};
use termcolor::ColorChoice;
use yubikey::{Serial, YubiKey};

/// The `yubikey` CLI utility
#[derive(Debug, Parser)]
pub struct YubiKeyCli {
    /// Serial number of the YubiKey to connect to
    #[clap(short = 's', long = "serial")]
    pub serial: Option<Serial>,

    /// Subcommand to execute.
    #[clap(subcommand)]
    pub command: Commands,
}

impl YubiKeyCli {
    /// Run the underlying command type or print usage info and exit
    pub fn run(&self) {
        // TODO(tarcieri): make this more configurable
        terminal::set_color_choice(ColorChoice::Auto);

        // Only show logs if `RUST_LOG` is set
        if env::var("RUST_LOG").is_ok() {
            env_logger::builder().format_timestamp(None).init();
        }

        // Only commands that talk to a YubiKey open one. `version` works with
        // nothing attached, and `readers` works with several keys attached.
        self.command.run(|| self.yubikey_init())
    }

    /// Initialize the YubiKey client driver
    fn yubikey_init(&self) -> YubiKey {
        match self.serial {
            Some(serial) => YubiKey::open_by_serial(serial).unwrap_or_else(|e| {
                status_err!("couldn't open YubiKey (serial #{}): {}", serial, e);
                exit(1);
            }),
            None => YubiKey::open().unwrap_or_else(|e| {
                status_err!("couldn't open default YubiKey: {}", e);
                exit(1);
            }),
        }
    }
}

/// Subcommands of this application
#[derive(Debug, Parser)]
pub enum Commands {
    /// `version` subcommand
    #[clap(about = "display version information")]
    Version(VersionOpts),

    /// `readers` subcommand
    #[clap(about = "list detected readers")]
    Readers(ReadersCmd),

    /// `status` subcommand
    #[clap(about = "show yubikey status")]
    Status(StatusCmd),
}

impl Commands {
    /// Run the given command.
    ///
    /// `open` connects to the YubiKey to act on. It is called only by
    /// commands that need a device.
    pub fn run(&self, open: impl FnOnce() -> YubiKey) {
        match self {
            Commands::Version(version) => version.run(),
            Commands::Readers(list) => list.run(),
            Commands::Status(status) => status.run(open()),
        }
    }
}

/// Version options
#[derive(Debug, Parser)]
pub struct VersionOpts {}

impl VersionOpts {
    /// Display version information
    pub fn run(&self) {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    }
}

#[cfg(test)]
mod tests {
    use super::{Commands, YubiKeyCli};
    use clap::Parser;

    fn parse(args: &[&str]) -> YubiKeyCli {
        YubiKeyCli::try_parse_from(args).expect("valid arguments")
    }

    /// `version` must work with no YubiKey attached.
    #[test]
    fn version_does_not_open_a_yubikey() {
        let cli = parse(&["yubikey", "version"]);
        assert!(matches!(cli.command, Commands::Version(_)));

        cli.command
            .run(|| panic!("`version` must not open a YubiKey"));
    }

    #[test]
    fn subcommands_and_serial_are_parsed() {
        assert!(matches!(
            parse(&["yubikey", "readers"]).command,
            Commands::Readers(_)
        ));

        let cli = parse(&["yubikey", "--serial", "12345678", "status"]);
        assert!(matches!(cli.command, Commands::Status(_)));
        assert_eq!(cli.serial.map(u32::from), Some(12345678));
    }

    #[test]
    fn a_subcommand_is_required() {
        assert!(YubiKeyCli::try_parse_from(["yubikey"]).is_err());
        assert!(YubiKeyCli::try_parse_from(["yubikey", "--serial", "abc", "status"]).is_err());
    }
}
