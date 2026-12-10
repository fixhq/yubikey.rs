//! `yubikey` command-line utility

use clap::Parser;
use yubikey_cli::commands::YubiKeyCli;

fn main() {
    YubiKeyCli::parse().run()
}
