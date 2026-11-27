use core::fmt;

use rustls_pki_types::pem;

/// Why an operation could not produce a result.
///
/// The message is written for a person: the page shows it as it is, or after a few words of
/// its own.
#[derive(Debug)]
pub struct Error(String);

impl From<String> for Error {
    fn from(message: String) -> Self {
        Self(message)
    }
}

impl From<&str> for Error {
    fn from(message: &str) -> Self {
        Self(message.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for Error {}

/// Says what is wrong with some PEM text, in words. The parser's own message gives the
/// marker it was looking for as a list of byte values.
pub(crate) fn pem_error(error: &pem::Error) -> String {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_string();
    match error {
        pem::Error::MissingSectionEnd { end_marker } => format!(
            "the text is cut short, with no -----END {}----- line",
            text(end_marker)
        ),
        pem::Error::IllegalSectionStart { line } => {
            format!("this is not a -----BEGIN line: {}", text(line))
        }
        pem::Error::Base64Decode(reason) => format!("a block is not base64: {reason}"),
        other => other.to_string(),
    }
}
