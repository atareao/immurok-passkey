//! Command line interface: native messaging manifest installation and
//! credential inspection.

pub mod install;
pub mod pin;
pub mod unlock;

use std::io::Write;

use crate::error::Error;
use crate::storage::sqlite::{CredentialStore, Revocation};

/// Writes the credential table to `out`.
///
/// # Errors
///
/// Returns [`Error::StorageError`] when the database cannot be read and
/// [`Error::HostInternal`] when writing to `out` fails.
pub fn list(store: &CredentialStore, out: &mut impl Write) -> Result<(), Error> {
    let credentials = store.list()?;
    if credentials.is_empty() {
        return write_line(out, "no credentials stored");
    }

    let headers = ["RP ID", "USER", "SIGN COUNT", "LAST USED", "CREDENTIAL"];
    let mut rows: Vec<[String; 5]> = credentials
        .iter()
        .map(|credential| {
            [
                sanitize(&credential.rp_id),
                sanitize(&credential.user_name),
                credential.sign_count.to_string(),
                sanitize(credential.last_used_at.as_deref().unwrap_or("-")),
                credential.hex_prefix(),
            ]
        })
        .collect();

    let mut widths = headers.map(str::len);
    for row in &rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.len());
        }
    }

    let header_line = format_row(&headers.map(str::to_owned), &widths);
    write_line(out, &header_line)?;
    write_line(out, &"-".repeat(header_line.len()))?;
    for row in &mut rows {
        let line = format_row(row, &widths);
        write_line(out, &line)?;
    }
    Ok(())
}

/// Revokes the credential matching a hexadecimal prefix.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] for an invalid, ambiguous or unknown
/// prefix, and [`Error::StorageError`] for database failures.
pub fn revoke(
    store: &mut CredentialStore,
    prefix: &str,
    out: &mut impl Write,
) -> Result<(), Error> {
    match store.revoke_prefix(prefix)? {
        Revocation::Deleted { credential_id } => {
            write_line(out, &format!("revoked {}", hex::encode(credential_id)))
        }
        Revocation::Ambiguous { matches } => Err(Error::InvalidRequest(format!(
            "prefix `{prefix}` matches {matches} credentials; use a longer prefix"
        ))),
        Revocation::NotFound => Err(Error::InvalidRequest(format!(
            "no credential matches prefix `{prefix}`"
        ))),
    }
}

fn format_row(cells: &[String; 5], widths: &[usize; 5]) -> String {
    let mut line = String::new();
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            line.push_str("  ");
        }
        line.push_str(cell);
        if index + 1 < cells.len() {
            line.push_str(&" ".repeat(widths[index] - cell.len()));
        }
    }
    line
}

fn write_line(out: &mut impl Write, line: &str) -> Result<(), Error> {
    writeln!(out, "{line}").map_err(|err| Error::HostInternal(format!("write output: {err}")))
}

/// Escapes control characters (ESC/ANSI, newlines, tabs, …) so database text
/// cannot manipulate the terminal or break the table layout.
fn sanitize(value: &str) -> String {
    value.chars().flat_map(char::escape_default).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::sqlite::NewCredential;

    #[test]
    fn list_escapes_control_characters_in_database_text() {
        let store = CredentialStore::open_in_memory().expect("store");
        store
            .insert(NewCredential {
                credential_id: vec![0xab; 32],
                rp_id: "evil.example\u{1b}[31m".to_owned(),
                rp_name: "Evil".to_owned(),
                user_id: b"user".to_vec(),
                user_name: "\u{1b}[31mred\nfake".to_owned(),
                private_key_der: vec![0x30],
                discoverable: false,
                user_display_name: String::new(),
            })
            .expect("insert");

        let mut output = Vec::new();
        list(&store, &mut output).expect("list");
        let text = String::from_utf8(output).expect("utf8");

        assert!(
            !text.contains('\u{1b}'),
            "raw ESC must not reach the terminal"
        );
        assert!(text.contains("\\u{1b}[31m"), "ESC is escaped: {text:?}");
        assert!(text.contains("red\\nfake"), "newline is escaped: {text:?}");
        assert_eq!(text.lines().count(), 3, "header + separator + one row");
    }
}
