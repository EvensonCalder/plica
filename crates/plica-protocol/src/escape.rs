use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EscapeError {
    #[error("invalid escape sequence in TSV text")]
    InvalidEscape,
    #[error("alias must be non-empty and must not contain control or bidi characters")]
    InvalidAlias,
}

#[inline]
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

#[inline]
pub fn is_unsafe_control(c: char) -> bool {
    let cp = c as u32;
    cp <= 0x1F || (0x7F..=0x9F).contains(&cp) || is_bidi_control(c)
}

/// Reversible TSV/terminal escaping per PLICA.md Section 14.2.
pub fn escape_tsv_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if is_unsafe_control(c) => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{{{:X}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Lossless inverse of `escape_tsv_text`.
pub fn unescape_tsv_text(input: &str) -> Result<String, EscapeError> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('u') => {
                if chars.next() != Some('{') {
                    return Err(EscapeError::InvalidEscape);
                }
                let mut hex_str = String::new();
                let mut closed = false;
                for hc in chars.by_ref() {
                    if hc == '}' {
                        closed = true;
                        break;
                    }
                    hex_str.push(hc);
                }
                if !closed || hex_str.is_empty() || hex_str.len() > 6 {
                    return Err(EscapeError::InvalidEscape);
                }
                let cp =
                    u32::from_str_radix(&hex_str, 16).map_err(|_| EscapeError::InvalidEscape)?;
                let ch = char::from_u32(cp).ok_or(EscapeError::InvalidEscape)?;
                out.push(ch);
            }
            _ => return Err(EscapeError::InvalidEscape),
        }
    }
    Ok(out)
}

/// Validate a local alias/contact name per PLICA.md Section 13.1.
/// Rejects empty strings, leading/trailing whitespace, and unsafe control/bidi characters.
pub fn validate_alias(alias: &str) -> Result<(), EscapeError> {
    if alias.is_empty() || alias.trim() != alias || alias.chars().any(is_unsafe_control) {
        return Err(EscapeError::InvalidAlias);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsv_escape_roundtrip_and_bidi_safety() {
        let samples = [
            "plain hello 🌍",
            "line1\nline2\tcol\r\\backslash",
            "ansi \x1b[31mred\x1b[0m and del \x7f",
            "bidi \u{202E}spoof\u{2066}end\u{061C}",
            "",
        ];
        for s in samples {
            let esc = escape_tsv_text(s);
            assert!(!esc.contains('\t'));
            assert!(!esc.contains('\n'));
            assert!(!esc.contains('\r'));
            assert!(!esc.chars().any(is_unsafe_control));
            assert_eq!(unescape_tsv_text(&esc).unwrap(), s);
        }
    }

    #[test]
    fn alias_validation() {
        assert!(validate_alias("Bob").is_ok());
        assert!(validate_alias("Alice (Work)").is_ok());
        assert!(validate_alias("").is_err());
        assert!(validate_alias("Bob\tEvil").is_err());
        assert!(validate_alias("Bob\nEvil").is_err());
        assert!(validate_alias("Bob\u{202E}").is_err());
    }
}
