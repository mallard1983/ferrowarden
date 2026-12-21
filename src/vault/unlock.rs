use zeroize::Zeroizing;

use crate::error::{FerroError, FerroResult};

/// Read the master password from a file, returning it as a Zeroizing string.
/// The file holds the password and nothing else: one line, with or without
/// line endings (`\n` or `\r\n`) after it. Only the line endings at the end
/// are removed; a file with a second line of text is refused, because the password would
/// otherwise be the lines and the line break between them, and fail to unlock
/// for a reason nobody could see. The caller passes the result straight to
/// `Vault::unlock`, which consumes and wipes it.
pub fn read_password_file(path: &std::path::Path) -> FerroResult<Zeroizing<String>> {
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| FerroError::Config(format!("Cannot read unlock file: {}", e)))?,
    );

    // Trim trailing newlines only — preserve any intentional whitespace in the
    // password. The same rule as every other secret file (config::secrets).
    // Checked on the borrowed text, so a refused file leaves no copy; the one
    // copy is made in a wiped string.
    let password = crate::config::secrets::strip_line_end(&raw);

    if password.is_empty() {
        return Err(FerroError::Config("Unlock file is empty".to_string()));
    }
    // The content is not in the message: it is the password.
    if password.contains(['\n', '\r']) {
        return Err(FerroError::Config(
            "Unlock file has more than one line: it must hold the master password alone, on one line"
                .to_string(),
        ));
    }

    Ok(Zeroizing::new(password.to_string()))
}

#[cfg(test)]
mod tests;
