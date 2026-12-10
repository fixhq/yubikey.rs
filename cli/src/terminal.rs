//! Status messages

use sha2::{Digest, Sha256};
use std::{
    io::{self, Write},
    str,
    sync::{LazyLock, Mutex},
};
use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, StandardStreamLock, WriteColor};
use x509_cert::der::Encode;
use yubikey::{YubiKey, certificate::Certificate, piv::*};

/// Print a success status message (in green if colors are enabled)
#[macro_export]
macro_rules! status_ok {
    ($status:expr, $msg:expr) => {
        $crate::terminal::Status::new()
            .justified()
            .bold()
            .color(termcolor::Color::Green)
            .status($status)
            .print_stdout($msg);
    };
    ($status:expr, $fmt:expr, $($arg:tt)+) => {
        $crate::status_ok!($status, format!($fmt, $($arg)+));
    };
}

/// Print a warning status message (in yellow if colors are enabled)
#[macro_export]
macro_rules! status_warn {
    ($msg:expr) => {
        $crate::terminal::Status::new()
            .bold()
            .color(termcolor::Color::Yellow)
            .status("warning:")
            .print_stdout($msg);
    };
    ($fmt:expr, $($arg:tt)+) => {
        $crate::status_warn!(format!($fmt, $($arg)+));
    };
}

/// Print an error message (in red if colors are enabled)
#[macro_export]
macro_rules! status_err {
    ($msg:expr) => {
        $crate::terminal::Status::new()
            .bold()
            .color(termcolor::Color::Red)
            .status("error:")
            .print_stderr($msg);
    };
    ($fmt:expr, $($arg:tt)+) => {
        $crate::status_err!(format!($fmt, $($arg)+));
    };
}

/// Color configuration
static COLOR_CHOICE: LazyLock<Mutex<Option<ColorChoice>>> = LazyLock::new(|| Mutex::new(None));

/// Standard output
pub static STDOUT: LazyLock<StandardStream> =
    LazyLock::new(|| StandardStream::stdout(get_color_choice()));

/// Standard error
pub static STDERR: LazyLock<StandardStream> =
    LazyLock::new(|| StandardStream::stderr(get_color_choice()));

/// Obtain the color configuration.
///
/// Panics if no configuration has been provided.
fn get_color_choice() -> ColorChoice {
    let choice = COLOR_CHOICE.lock().unwrap();
    *choice
        .as_ref()
        .expect("terminal stream accessed before initialized!")
}

/// Set the color configuration.
///
/// Panics if the terminal has already been configured.
pub(super) fn set_color_choice(color_choice: ColorChoice) {
    let mut choice = COLOR_CHOICE.lock().unwrap();
    assert!(choice.is_none(), "terminal colors already configured!");
    *choice = Some(color_choice);
}

/// Status message builder
#[derive(Clone, Debug, Default)]
pub struct Status {
    /// Should the status be justified?
    justified: bool,

    /// Should colors be bold?
    bold: bool,

    /// Color in which status should be displayed
    color: Option<Color>,

    /// Prefix of the status message (e.g. `Success`)
    status: Option<String>,
}

impl Status {
    /// Create a new status message with default settings
    pub fn new() -> Self {
        Self::default()
    }

    /// Justify status on display
    pub fn justified(mut self) -> Self {
        self.justified = true;
        self
    }

    /// Make colors bold
    pub fn bold(mut self) -> Self {
        self.bold = true;
        self
    }

    /// Set the colors used to display this message
    pub fn color(mut self, c: Color) -> Self {
        self.color = Some(c);
        self
    }

    /// Set a status message to display
    pub fn status<S>(mut self, msg: S) -> Self
    where
        S: ToString,
    {
        self.status = Some(msg.to_string());
        self
    }

    /// Print the given message to stdout
    pub fn print_stdout(self, msg: impl AsRef<str>) {
        self.print(&STDOUT, msg).expect("error printing to stdout!")
    }

    /// Print the given message to stderr
    pub fn print_stderr(self, msg: impl AsRef<str>) {
        self.print(&STDERR, msg).expect("error printing to stderr!")
    }

    /// Print the given message
    fn print(self, stream: &StandardStream, msg: impl AsRef<str>) -> io::Result<()> {
        let mut s = stream.lock();
        s.reset()?;
        s.set_color(ColorSpec::new().set_fg(self.color).set_bold(self.bold))?;

        if let Some(status) = self.status {
            if self.justified {
                write!(s, "{:>12}", status)?;
            } else {
                write!(s, "{}", status)?;
            }
        }

        s.reset()?;
        writeln!(s, " {}", msg.as_ref())?;
        s.flush()?;

        Ok(())
    }
}

/// Write information about certificate found in slot a la yubico-piv-tool output.
pub fn print_cert_info(
    yubikey: &mut YubiKey,
    slot: SlotId,
    stream: &mut StandardStreamLock<'_>,
) -> io::Result<()> {
    let slot_id: u8 = slot.into();

    let cert = match Certificate::read(yubikey, slot) {
        Ok(c) => c,
        // Nothing stored in this slot.
        Err(yubikey::Error::NotFound) => return Ok(()),
        // The slot could not be read or holds something unusable: show that,
        // so it is not mistaken for an empty slot.
        Err(e) => {
            print_attr(stream, "Slot", format!("{:x}", slot_id))?;
            print_attr(stream, "Error", e)?;
            return Ok(());
        }
    };
    let cert = &cert.cert;

    let fingerprint = Sha256::digest(
        cert.to_der()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
    );
    print_attr(stream, "Slot", format!("{:x}", slot_id))?;
    print_attr(
        stream,
        "Algorithm",
        cert.tbs_certificate()
            .subject_public_key_info()
            .algorithm
            .oid,
    )?;

    print_attr(stream, "Subject", cert.tbs_certificate().subject())?;
    print_attr(stream, "Issuer", cert.tbs_certificate().issuer())?;
    print_attr(
        stream,
        "Fingerprint",
        hex::upper::encode_string(&fingerprint),
    )?;
    print_attr(
        stream,
        "Not Before",
        cert.tbs_certificate().validity().not_before,
    )?;
    print_attr(
        stream,
        "Not After",
        cert.tbs_certificate().validity().not_after,
    )?;

    Ok(())
}

/// Makes text that came from a device safe to print.
///
/// Certificate fields, reader names and the like are chosen by whoever set up
/// the device, not by the person looking at the terminal. Control characters
/// (which include the escape that starts a terminal control sequence, and
/// line breaks that could fake extra output lines) and invisible or
/// direction-changing Unicode characters are shown as `\u{..}` escapes
/// instead of being sent to the terminal.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());

    for c in text.chars() {
        if c.is_control() || is_invisible_or_bidi(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }

    out
}

/// Zero-width characters, line and paragraph separators, and the characters
/// that override or isolate text direction.
fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Print a labeled attribute. The value is passed through [`printable`].
pub fn print_attr(
    stream: &mut StandardStreamLock<'_>,
    name: &str,
    value: impl ToString,
) -> io::Result<()> {
    stream.set_color(ColorSpec::new().set_bold(true))?;
    write!(stream, "{:>12}:", name)?;
    stream.reset()?;
    writeln!(stream, " {}", printable(&value.to_string()))?;
    stream.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::printable;

    #[test]
    fn ordinary_text_is_unchanged() {
        for text in [
            "CN=Alice Example,O=Example Corp",
            "Yubico YubiKey OTP+FIDO+CCID 00 00",
            "Zo\u{eb} M\u{fc}ller \u{2014} \u{65e5}\u{672c}\u{8a9e}",
            "",
        ] {
            assert_eq!(printable(text), text);
        }
    }

    /// An escape sequence that would clear the screen or recolor the output.
    #[test]
    fn terminal_escape_sequences_are_shown_not_sent() {
        assert_eq!(
            printable("CN=evil\u{1b}[2J\u{1b}[31m"),
            "CN=evil\\u{1b}[2J\\u{1b}[31m"
        );
        assert!(!printable("\u{1b}]0;title\u{7}").contains(['\u{1b}', '\u{7}']));
    }

    /// Line breaks could make one field look like several lines of output.
    #[test]
    fn line_breaks_are_shown_not_sent() {
        assert_eq!(
            printable("CN=a\n      Slot: 9a\r"),
            "CN=a\\u{a}      Slot: 9a\\u{d}"
        );
        assert!(
            !printable("a\u{2028}b\u{2029}c\u{85}d\u{0}e")
                .contains(['\u{2028}', '\u{2029}', '\u{85}', '\u{0}'])
        );
    }

    /// Direction overrides can make text read as something it is not.
    #[test]
    fn direction_and_invisible_characters_are_shown_not_sent() {
        let spoofed = "CN=\u{202e}moc.elpmaxe\u{202c}\u{200b}\u{feff}\u{2066}";
        let shown = printable(spoofed);

        assert_eq!(
            shown,
            "CN=\\u{202e}moc.elpmaxe\\u{202c}\\u{200b}\\u{feff}\\u{2066}"
        );
        assert!(shown.is_ascii());
    }
}
