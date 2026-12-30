//! Transcript text as the matchers should see it. A transcript line is JSON,
//! so a line break in the conversation is the two characters `\n`. The `n`
//! then touches whatever starts the next line, and a rule or URL pattern that
//! opens with a word boundary never matches there. Terminal colors do the same
//! with the letter that ends the color code.

use std::borrow::Cow;

/// `text` with escaped whitespace and color codes turned into spaces. The
/// length in bytes stays the same, so an offset found here is valid in `text`.
/// Runs on every transcript line, hence the plain byte scan.
pub fn blank_separators(text: &str) -> Cow<'_, str> {
    if !text.contains(['\\', '\x1b']) {
        return Cow::Borrowed(text);
    }
    let mut bytes = text.as_bytes().to_vec();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' && bytes[i] != 0x1b {
            i += 1;
            continue;
        }
        let end = separator_end(&bytes, i);
        if let Some(end) = end {
            bytes[i..end].fill(b' ');
        }
        // Past the whole run of backslashes, so a long one is read once.
        i = end.unwrap_or_else(|| skip(&bytes, i + 1, |b| b == b'\\'));
    }
    // Only whole ASCII sequences were replaced, so this is still UTF-8.
    String::from_utf8(bytes).map_or(Cow::Borrowed(text), Cow::Owned)
}

/// Where the separator that starts at `start` ends, if one does. A run of
/// backslashes counts as one: JSON nested in JSON doubles them.
fn separator_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes[start] == 0x1b {
        return color_end(bytes, start + 1);
    }
    let at = skip(bytes, start, |b| b == b'\\');
    match bytes.get(at)? {
        b'n' | b'r' | b't' | b'b' | b'f' => Some(at + 1),
        b'u' if bytes.get(at + 1..at + 5)?.eq_ignore_ascii_case(b"001b") => color_end(bytes, at + 5),
        _ => None,
    }
}

/// The end of a color code's `[1;31m` part.
fn color_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'[') {
        return None;
    }
    let letter = skip(bytes, start + 1, |b| b.is_ascii_digit() || b == b';');
    bytes.get(letter)?.is_ascii_alphabetic().then_some(letter + 1)
}

fn skip(bytes: &[u8], from: usize, pass: impl Fn(u8) -> bool) -> usize {
    bytes[from..].iter().position(|b| !pass(*b)).map_or(bytes.len(), |n| from + n)
}

/// `text` without terminal color codes.
pub fn strip_colors(text: &str) -> Cow<'_, str> {
    if !text.contains('\x1b') {
        return Cow::Borrowed(text);
    }
    let (mut out, mut rest) = (String::with_capacity(text.len()), text);
    while let Some(at) = rest.find('\x1b') {
        out.push_str(&rest[..at]);
        rest = &rest[color_end(rest.as_bytes(), at + 1).unwrap_or(at + 1)..];
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Case-insensitive span of `needle` in `text`, as byte offsets into `text`.
/// ASCII folding only: both sides keep their byte lengths and char boundaries,
/// so the offsets can be used to slice the original text.
pub fn find_ignoring_case(text: &str, needle: &str) -> Option<(usize, usize)> {
    if needle.is_empty() {
        return None;
    }
    let at = text.to_ascii_lowercase().find(&needle.to_ascii_lowercase())?;
    Some((at, at + needle.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_colors_and_keeps_the_text() {
        assert_eq!(strip_colors("\x1b[1;31mré\x1b[0md\x1b"), "réd");
        assert!(matches!(strip_colors("plain"), Cow::Borrowed(_)));
    }

    #[test]
    fn finds_ascii_case_insensitively() {
        let text = "visit HTTPS://EXAMPLE.COM/x";
        let (start, end) = find_ignoring_case(text, "example.com").unwrap();
        assert_eq!(&text[start..end], "EXAMPLE.COM");
        assert_eq!(find_ignoring_case(text, ""), None);
    }

    #[test]
    fn finding_folds_ascii_only_and_keeps_char_boundaries() {
        // `İ` grows when lowercased and `K` shrinks, so the total byte length
        // stays the same while Unicode offsets no longer line up.
        let text = "İİhttps://K.com/x";
        let (start, end) = find_ignoring_case(text, "K.com").unwrap();
        assert_eq!(&text[start..end], "K.com");
    }

    #[test]
    fn blanks_escapes_and_colors_without_moving_anything() {
        for (text, expected) in [
            (r"a\nb", "a  b"),
            (r"a\\nb", "a   b"),
            (r"\u001b[32mok\u001b[0m", "          ok         "),
            ("\x1b[1;31mred", "       red"),
            (r"end\", r"end\"),
            (r"\u001b no \u00e9", r"\u001b no \u00e9"),
            (r#"say \"hi\" é\tx"#, r#"say \"hi\" é  x"#),
        ] {
            let out = blank_separators(text);
            assert_eq!(out, expected);
            assert_eq!(out.len(), text.len());
        }
        assert!(matches!(blank_separators("plain"), Cow::Borrowed(_)));
    }
}
