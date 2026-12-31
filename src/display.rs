//! Display-safe representations of untrusted structured text.

/// Escape characters that can alter terminal state or structured output.
pub(crate) fn escape_text(text: &str) -> String {
    let mut output = String::new();
    for c in text.chars() {
        if c.is_control()
            || c == '\\'
            || matches!(
                c,
                '\u{61c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            )
        {
            output.extend(c.escape_default());
        } else {
            output.push(c);
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_is_safe_and_readable() {
        assert_eq!(escape_text("plain 東京é"), "plain 東京é");
        assert_eq!(
            escape_text(
                "\\\n\r\u{1b}\u{85}\u{61c}\u{200e}\u{2028}\u{2029}\u{202e}\u{2066}\u{2069}"
            ),
            "\\\\\\n\\r\\u{1b}\\u{85}\\u{61c}\\u{200e}\\u{2028}\\u{2029}\\u{202e}\\u{2066}\\u{2069}"
        );
    }
}
