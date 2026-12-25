pub fn printable(text: &str) -> String {
    escape_controls(text, false)
}

pub fn printable_lines(text: &str) -> String {
    escape_controls(text, true)
}

fn escape_controls(text: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if (c.is_control() || is_deceptive(c)) && !(keep_newlines && c == '\n') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

fn is_deceptive(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'
            | '\u{200e}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printed_text_cannot_drive_the_terminal() {
        let text = "a\n\u{1b}[1A\r\u{1b}[2Kb\t";
        assert_eq!(printable_lines(text), "a\n\\u{1b}[1A\\r\\u{1b}[2Kb\\t");
        assert_eq!(printable(text), "a\\n\\u{1b}[1A\\r\\u{1b}[2Kb\\t");
    }

    #[test]
    fn printed_text_cannot_reorder_or_hide_what_is_shown() {
        for c in [
            '\u{61c}',
            '\u{200b}',
            '\u{200e}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0041}',
        ] {
            let escaped = format!("a\\u{{{:x}}}b", c as u32);
            assert_eq!(printable(&format!("a{c}b")), escaped);
            assert_eq!(printable_lines(&format!("a{c}b")), escaped);
        }
        assert_eq!(printable("日本語 é 👩\u{200d}💻"), "日本語 é 👩\u{200d}💻");
    }
}
