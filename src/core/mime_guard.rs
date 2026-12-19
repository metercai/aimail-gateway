//! MIME structure pre-scan and iterative part traversal (H-08).
//!
//! `mailparse::parse_mail` parses multipart messages recursively with no
//! depth or part-count limit. An attacker-controlled message with thousands
//! of nested multiparts can overflow the stack (abort in Rust) before any
//! higher-level check runs. This module mirrors mailparse's boundary walk
//! with an explicit work stack and applies hard limits *before* the real
//! parser is called:
//!
//! * maximum multipart nesting depth: [`MAX_MIME_DEPTH`] (32)
//! * maximum total MIME parts: [`MAX_MIME_PARTS`] (1000)
//!
//! The walk is intentionally iterative: even a maliciously deep structure
//! only grows the heap worklist, never the call stack.
//!
//! The same module also provides iterative part-search helpers so project
//! code never walks `ParsedMail::subparts` recursively.

use std::fmt;

use mailparse::MailHeaderMap;

/// Maximum allowed multipart nesting depth (root message = depth 0).
pub const MAX_MIME_DEPTH: usize = 32;
/// Maximum allowed total MIME parts (root message included).
pub const MAX_MIME_PARTS: usize = 1000;

/// Why a MIME message failed the structural guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MimeGuardError {
    /// A multipart part nests deeper than the configured limit.
    DepthExceeded { depth: usize, max: usize },
    /// The message contains more parts than the configured limit.
    PartsExceeded { parts: usize, max: usize },
}

impl fmt::Display for MimeGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MimeGuardError::DepthExceeded { depth, max } => {
                write!(f, "MIME nesting depth {depth} exceeds maximum {max}")
            }
            MimeGuardError::PartsExceeded { parts, max } => {
                write!(f, "MIME part count {parts} exceeds maximum {max}")
            }
        }
    }
}

impl std::error::Error for MimeGuardError {}

/// Search `line[ix_start..]` for `key` (plain byte search).
///
/// Unlike mailparse's internal helper this includes the final possible
/// starting index, which makes the guard only more conservative (it can
/// never miss a boundary mailparse would see).
fn find_from_u8(line: &[u8], ix_start: usize, key: &[u8]) -> Option<usize> {
    if key.is_empty() || ix_start >= line.len() || line.len() < key.len() {
        return None;
    }
    let last = line.len() - key.len();
    let mut i = ix_start;
    while i <= last {
        if line[i] == key[0] && &line[i..i + key.len()] == key {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Like [`find_from_u8`], but only matches at the start of `ix_start`'s
/// slice or right after a `\n` (the start of a line).
fn find_from_u8_line_prefix(line: &[u8], ix_start: usize, key: &[u8]) -> Option<usize> {
    let origin = ix_start;
    let mut start = ix_start;
    while let Some(ix) = find_from_u8(line, start, key) {
        if ix == origin || line[ix - 1] == b'\n' {
            return Some(ix);
        }
        start = ix + 1;
    }
    None
}

/// Pre-scan an attacker-controlled raw MIME message using the default limits.
///
/// Returns `Err` when the message is too deeply nested or has too many
/// parts. Call this *before* `mailparse::parse_mail`; rejecting here keeps
/// the recursive parser away from hostile input. A message that fails
/// internal header parsing needs no guard rejection because `parse_mail`
/// will return a parse error before recursing into that part.
pub fn precheck_mime(raw: &[u8]) -> Result<(), MimeGuardError> {
    precheck_mime_with_limits(raw, MAX_MIME_DEPTH, MAX_MIME_PARTS)
}

/// Same as [`precheck_mime`] with explicit limits (used by tests/embedders).
pub fn precheck_mime_with_limits(
    raw: &[u8],
    max_depth: usize,
    max_parts: usize,
) -> Result<(), MimeGuardError> {
    if max_parts == 0 {
        return Err(MimeGuardError::PartsExceeded { parts: 1, max: 0 });
    }
    let mut total_parts = 1usize;
    // (part bytes, nesting depth)
    let mut stack: Vec<(&[u8], usize)> = vec![(raw, 0)];

    while let Some((part, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(MimeGuardError::DepthExceeded {
                depth,
                max: max_depth,
            });
        }

        // Mirrors mailparse::parse_mail_recursive's header/content-type step.
        // Header parsing is non-recursive and erroring headers make the real
        // parser fail before it can recurse, so they are safe to skip here.
        let Ok((headers, ix_body)) = mailparse::parse_headers(part) else {
            continue;
        };
        let Some(ct_value) = headers.get_first_value("Content-Type") else {
            continue;
        };
        let ctype = mailparse::parse_content_type(&ct_value);
        if !ctype.mimetype.starts_with("multipart/") {
            continue;
        }
        let Some(boundary_param) = ctype.params.get("boundary") else {
            continue;
        };
        if part.len() <= ix_body {
            continue;
        }

        let boundary = format!("--{}", boundary_param);
        let Some(ix_body_end) = find_from_u8_line_prefix(part, ix_body, boundary.as_bytes()) else {
            continue;
        };
        let mut ix_boundary_end = ix_body_end + boundary.len();
        loop {
            // mailparse: find the newline ending the boundary line, then the
            // part runs until the next boundary line (or end of message).
            let Some(nl) = find_from_u8(part, ix_boundary_end, b"\n") else {
                break;
            };
            let ix_part_start = nl + 1;
            let ix_part_end = find_from_u8_line_prefix(part, ix_part_start, boundary.as_bytes())
                .unwrap_or(part.len());

            let child_depth = depth + 1;
            if child_depth > max_depth {
                return Err(MimeGuardError::DepthExceeded {
                    depth: child_depth,
                    max: max_depth,
                });
            }
            total_parts += 1;
            if total_parts > max_parts {
                return Err(MimeGuardError::PartsExceeded {
                    parts: total_parts,
                    max: max_parts,
                });
            }
            stack.push((&part[ix_part_start..ix_part_end], child_depth));

            ix_boundary_end = ix_part_end + boundary.len();
            if ix_boundary_end + 2 > part.len()
                || (part[ix_boundary_end] == b'-' && part[ix_boundary_end + 1] == b'-')
            {
                break;
            }
        }
    }
    Ok(())
}

/// Iteratively find the first MIME part with the given content type
/// (case-insensitive, pre-order).
pub fn find_part<'a, 'b>(
    root: &'a mailparse::ParsedMail<'b>,
    mimetype: &str,
) -> Option<&'a mailparse::ParsedMail<'b>> {
    let mut stack: Vec<&'a mailparse::ParsedMail<'b>> = vec![root];
    while let Some(part) = stack.pop() {
        if part.ctype.mimetype.eq_ignore_ascii_case(mimetype) {
            return Some(part);
        }
        // Push in reverse so the first child is visited first (pre-order).
        for sub in part.subparts.iter().rev() {
            stack.push(sub);
        }
    }
    None
}

/// Iteratively extract the decoded body of the first part matching
/// `mimetype`. Replaces the recursive `find_mime_part` / `body_signed_part`
/// helpers while preserving their first-match, pre-order behavior.
pub fn find_part_body(root: &mailparse::ParsedMail<'_>, mimetype: &str) -> Option<Vec<u8>> {
    find_part(root, mimetype)?.get_body_raw().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build `levels` nested multipart wrappers around a text leaf.
    fn nested_multipart(levels: usize) -> Vec<u8> {
        let mut out = String::new();
        let mut boundaries = Vec::new();
        for i in 0..levels {
            let boundary = format!("B{i}");
            boundaries.push(boundary.clone());
            out.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
            ));
            out.push_str(&format!("--{boundary}\r\n"));
        }
        out.push_str("Content-Type: text/plain\r\n\r\nhello\r\n");
        for boundary in boundaries.iter().rev() {
            out.push_str(&format!("--{boundary}--\r\n"));
        }
        out.into_bytes()
    }

    fn flat_multipart(parts: usize) -> Vec<u8> {
        let mut out = String::from("Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n");
        for i in 0..parts {
            out.push_str(&format!(
                "--B\r\nContent-Type: text/plain\r\n\r\npart {i}\r\n"
            ));
        }
        out.push_str("--B--\r\n");
        out.into_bytes()
    }

    #[test]
    fn shallow_and_deep_within_limit_pass() {
        assert!(precheck_mime(&nested_multipart(8)).is_ok());
        // 32 nesting levels -> deepest part is at depth 32, still allowed.
        assert!(precheck_mime(&nested_multipart(32)).is_ok());
    }

    #[test]
    fn deep_nesting_is_rejected() {
        let raw = nested_multipart(64);
        let err = precheck_mime(&raw).expect_err("64 levels must be rejected");
        assert!(
            matches!(err, MimeGuardError::DepthExceeded { .. }),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn very_deep_nesting_does_not_overflow_stack() {
        let raw = nested_multipart(512);
        let err = precheck_mime(&raw).expect_err("512 levels must be rejected");
        assert!(matches!(err, MimeGuardError::DepthExceeded { .. }));
    }

    #[test]
    fn too_many_parts_is_rejected() {
        // 1001 children + root = 1002 parts.
        let raw = flat_multipart(1001);
        let err = precheck_mime(&raw).expect_err(">1000 parts must be rejected");
        assert!(
            matches!(err, MimeGuardError::PartsExceeded { .. }),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn large_but_valid_message_passes() {
        // 999 children + root = exactly 1000 parts.
        let raw = flat_multipart(999);
        precheck_mime(&raw).expect("1000 total parts is within the limit");
    }

    #[test]
    fn find_part_body_is_iterative_and_pre_order() {
        let raw = concat!(
            "Content-Type: multipart/mixed; boundary=\"B\"\r\n",
            "\r\n",
            "--B\r\n",
            "Content-Type: text/plain\r\n\r\n",
            "hello\r\n",
            "--B\r\n",
            "Content-Type: application/vnd.aimail.body-signed\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "aGVsbG8=\r\n",
            "--B--\r\n",
        );
        let parsed = mailparse::parse_mail(raw.as_bytes()).expect("mime");
        assert_eq!(
            find_part_body(&parsed, "application/vnd.aimail.body-signed"),
            Some(b"hello".to_vec())
        );
    }

    #[test]
    fn find_part_body_walks_deeply_without_recursion() {
        let raw = nested_multipart(64);
        // Parsing this directly is safe at 64 levels; the traversal itself is
        // iterative and must find the leaf.
        let parsed = mailparse::parse_mail(&raw).expect("mime");
        assert_eq!(
            find_part_body(&parsed, "text/plain"),
            Some(b"hello\r\n".to_vec())
        );
    }

    #[test]
    fn parse_mime_detailed_entry_also_guards_structure() {
        let raw = nested_multipart(64);
        let err = crate::core::email::factory::EmailFactory::parse_mime_detailed(&raw)
            .expect_err("shared parse entry must reject deep MIME");
        assert!(format!("{err}").contains("MIME structure rejected"));
    }
}
