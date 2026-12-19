// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lexical name admission (`F1` and `F3` of `filesystem-access/v0`).
//!
//! Never collapses `.` or `..` lexically before traversal.

use crate::{Error, ErrorKind, PolicyReason, Profile, Result};

/// Maximum length in UTF-8 bytes of a caller-supplied relative name or link target.
pub const MAX_NAME_BYTES: usize = 4096;

/// Default and maximum symlink hop budget under `containment/v0`.
pub const DEFAULT_MAX_SYMLINK_HOPS: u8 = 40;

/// Maximum configurable symlink hop budget (`1..=40`).
pub const MAX_SYMLINK_HOPS: u8 = 40;

/// Maximum configurable `read_dir` entry bound (`0..=131072`), plain and
/// metadata mode alike (the `walk` ceiling).
pub const MAX_READ_DIR_ENTRIES: usize = 131_072;

/// Maximum configurable `walk` entry bound (`0..=131072`).
pub const MAX_WALK_ENTRIES: usize = 131_072;

/// Maximum configurable `walk` depth bound (`1..=256`).
pub const MAX_WALK_DEPTH: u32 = 256;

/// Maximum configurable `open_read` byte bound (`0..=2^53-1`, the schema maximum).
pub const MAX_READ_BYTES: u64 = 9_007_199_254_740_991;

/// Returns `true` if `value` begins with `/`, `\`, or an ASCII drive prefix `X:`.
pub fn is_rooted_spelling(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.starts_with(b"/") || bytes.starts_with(b"\\") {
        return true;
    }
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Returns `true` if `segment` matches a Windows reserved device name under F1:
/// strip trailing ASCII spaces and dots, take the stem before the first `.`,
/// strip trailing ASCII spaces from that stem, and compare ASCII
/// case-insensitively against `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
/// `LPT1`–`LPT9`, and superscript digits `¹` (`\u{00b9}`), `²` (`\u{00b2}`),
/// `³` (`\u{00b3}`).
pub fn is_windows_reserved_device(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
    {
        return true;
    }
    if stem.len() >= 4 {
        let prefix = &stem.as_bytes()[..3];
        if prefix.eq_ignore_ascii_case(b"COM") || prefix.eq_ignore_ascii_case(b"LPT") {
            let rest = &stem[3..];
            return matches!(
                rest,
                "1" | "2"
                    | "3"
                    | "4"
                    | "5"
                    | "6"
                    | "7"
                    | "8"
                    | "9"
                    | "\u{00b9}"
                    | "\u{00b2}"
                    | "\u{00b3}"
            );
        }
    }
    false
}

/// Validates a caller-supplied relative name (`link_target == false`) or a
/// decoded symlink target (`link_target == true`) under `profile` per F1 and F3,
/// returning the uncollapsed sequence of components.
///
/// - Preserves every `.` and `..` segment when `profile == Profile::Containment`.
/// - Refuses `.` and `..` as [`ErrorKind::InvalidName`] when `profile == Profile::NoLinks`.
/// - When `link_target == true`, a rooted target (`/`, `\`, or `X:`) fails with
///   [`ErrorKind::PolicyDenied`] ([`PolicyReason::Escape`]) before separator checks.
pub fn admitted_components(value: &str, profile: Profile, link_target: bool) -> Result<Vec<&str>> {
    if value.as_bytes().contains(&0) {
        return Err(Error::new(ErrorKind::InvalidName, "name contains NUL byte"));
    }
    if is_rooted_spelling(value) {
        if link_target {
            return Err(Error::policy_denied(
                PolicyReason::Escape,
                "rooted link target escapes held root",
            ));
        }
        return Err(Error::new(
            ErrorKind::InvalidName,
            "rooted path is not a root-relative name",
        ));
    }
    if value.is_empty()
        || value.len() > MAX_NAME_BYTES
        || value.contains('\\')
        || value.contains(':')
    {
        return Err(Error::new(
            ErrorKind::InvalidName,
            "name violates portable relative syntax",
        ));
    }
    let components: Vec<&str> = value.split('/').collect();
    for &component in &components {
        if component.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidName,
                "name contains empty path segment",
            ));
        }
        if component == "." || component == ".." {
            if profile == Profile::NoLinks {
                return Err(Error::new(
                    ErrorKind::InvalidName,
                    "dot and dot-dot segments are refused under no-links/v0",
                ));
            }
            continue;
        }
        if component.ends_with('.')
            || component.ends_with(' ')
            || is_windows_reserved_device(component)
        {
            return Err(Error::new(
                ErrorKind::InvalidName,
                "segment uses a trailing dot/space or reserved device alias",
            ));
        }
    }
    Ok(components)
}

/// Validates a single observed directory entry name (`observed-name.schema.json`).
///
/// Observed names may include filenames that would be refused as traversal
/// inputs (such as reserved device names), but must be non-empty UTF-8 scalar
/// strings without NUL or `/` and never `.` or `..`.
pub fn validate_observed_entry_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || name == "."
        || name == ".."
        || name.as_bytes().contains(&0)
        || name.contains('/')
    {
        return Err(Error::new(
            ErrorKind::InvalidName,
            "unrepresentable directory entry name",
        ));
    }
    Ok(())
}
