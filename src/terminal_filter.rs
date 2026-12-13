//! Streaming PJ003 rendering allowlist. One instance belongs to one terminal.
#[derive(Default, Clone, Copy)]
enum State {
    #[default]
    Text,
    Esc,
    Csi,
    String {
        osc: bool,
        esc: bool,
    },
}

const LIMIT: usize = 256;

/// Attach metadata may contain only the mode switches specified in §15.11.
pub(crate) fn valid_attach_modes(mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        if bytes.starts_with(b"\x1b=") || bytes.starts_with(b"\x1b>") {
            bytes = &bytes[2..];
            continue;
        }
        let Some(params) = bytes.strip_prefix(b"\x1b[?") else {
            return false;
        };
        let Some(end) = params
            .iter()
            .take(LIMIT - 3)
            .position(|b| matches!(b, b'h' | b'l'))
        else {
            return false;
        };
        if !params[..end]
            .split(|&b| b == b';')
            .all(|field| decimal(field).is_some_and(|mode| crate::modes::FOLLOWED.contains(&mode)))
        {
            return false;
        }
        bytes = &params[end + 1..];
    }
    true
}

#[derive(Default, Clone)]
pub(crate) struct TerminalFilter {
    state: State,
    // At most LIMIT bytes, or LIMIT + 1 as the oversized-command sentinel.
    command: Vec<u8>,
    utf8: [u8; 4],
    pending: usize,
}

impl TerminalFilter {
    /// Append only complete text and validated commands. Drop the instance at handoff.
    pub(crate) fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) {
        for &byte in data {
            if self.pending != 0 {
                self.utf8[self.pending] = byte;
                self.pending += 1;
                match std::str::from_utf8(&self.utf8[..self.pending]) {
                    Ok(text) => {
                        if !text.chars().next().unwrap().is_control() {
                            out.extend_from_slice(text.as_bytes());
                        }
                        self.pending = 0;
                        continue;
                    }
                    Err(e) if e.error_len().is_none() => continue,
                    Err(_) => {
                        out.extend_from_slice("�".as_bytes());
                        self.pending = 0;
                        // The newest byte is outside the maximal ill-formed subpart.
                    }
                }
            }

            if matches!(byte, 0x18 | 0x1a) {
                self.state = State::Text;
                self.command.clear();
                continue;
            }
            if let State::String { osc, esc } = self.state {
                self.state = if (osc && byte == 7) || (esc && byte == b'\\') {
                    State::Text
                } else {
                    State::String {
                        osc,
                        esc: byte == 0x1b,
                    }
                };
                continue;
            }
            if byte == 0x1b {
                self.command.clear();
                self.command.push(byte);
                self.state = State::Esc;
                continue;
            }

            match self.state {
                State::Text => match byte {
                    8..=10 | 13..=15 | 32..=126 => out.push(byte),
                    0xc2..=0xf4 => {
                        self.utf8[0] = byte;
                        self.pending = 1;
                    }
                    0x80..=0xff => out.extend_from_slice("�".as_bytes()),
                    _ => {}
                },
                State::Esc if self.command.len() == 1 && byte == b'[' => {
                    self.command.push(byte);
                    self.state = State::Csi;
                }
                State::Esc if self.command.len() == 1 && b"]P_^X".contains(&byte) => {
                    self.command.clear();
                    self.state = State::String {
                        osc: byte == b']',
                        esc: false,
                    };
                }
                State::Esc | State::Csi => {
                    let csi = matches!(self.state, State::Csi);
                    if self.command.len() <= LIMIT {
                        self.command.push(byte);
                    }
                    if ((if csi { 0x40 } else { 0x30 })..=0x7e).contains(&byte) {
                        if self.command.len() <= LIMIT {
                            let allowed = if csi {
                                allowed_csi(&self.command[2..self.command.len() - 1], byte)
                            } else {
                                matches!(
                                    &self.command[1..],
                                    b"7" | b"8"
                                        | b"D"
                                        | b"E"
                                        | b"M"
                                        | b"="
                                        | b">"
                                        | b"(B"
                                        | b"(0"
                                        | b")B"
                                        | b")0"
                                )
                            };
                            if allowed {
                                out.extend_from_slice(&self.command);
                            }
                        }
                        self.command.clear();
                        self.state = State::Text;
                    }
                }
                State::String { .. } => unreachable!(),
            }
        }
    }
}

pub(crate) fn decimal(field: &[u8]) -> Option<u16> {
    if field.is_empty() {
        return None;
    }
    field.iter().try_fold(0u16, |n, &b| {
        if !b.is_ascii_digit() {
            return None;
        }
        n.checked_mul(10)?.checked_add(u16::from(b - b'0'))
    })
}

fn optional(field: &[u8], max: u16) -> bool {
    field.is_empty() || decimal(field).is_some_and(|n| n <= max)
}

fn component(field: &[u8]) -> bool {
    decimal(field).is_some_and(|n| n <= 255)
}

fn allowed_sgr(params: &[u8]) -> bool {
    let mut fields = params.split(|&b| b == b';');
    while let Some(field) = fields.next() {
        if field.contains(&b':') {
            let mut parts = field.split(|&b| b == b':');
            if !matches!(parts.next().and_then(decimal), Some(38 | 48)) {
                return false;
            }
            let valid = match parts.next().and_then(decimal) {
                Some(5) => parts.next().is_some_and(component),
                Some(2) => {
                    let first = parts.next();
                    let red = if first == Some(&[][..]) {
                        parts.next()
                    } else {
                        first
                    };
                    red.is_some_and(component)
                        && (0..2).all(|_| parts.next().is_some_and(component))
                }
                _ => false,
            };
            if !valid || parts.next().is_some() {
                return false;
            }
        } else if !field.is_empty() {
            match decimal(field) {
                Some(0..=5 | 7..=9 | 22..=25 | 27..=37 | 39..=47 | 49 | 90..=97 | 100..=107) => {}
                Some(38 | 48) => {
                    let components = match fields.next().and_then(decimal) {
                        Some(2) => 3,
                        Some(5) => 1,
                        _ => return false,
                    };
                    if !(0..components).all(|_| fields.next().is_some_and(component)) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    true
}

fn allowed_csi(params: &[u8], final_byte: u8) -> bool {
    match final_byte {
        b'm' => allowed_sgr(params),
        b'H' | b'f' | b'r' => {
            let mut fields = params.split(|&b| b == b';');
            fields.by_ref().take(2).all(|f| optional(f, u16::MAX)) && fields.next().is_none()
        }
        b'J' | b'K' => optional(params, 2),
        b'b' => optional(params, 4096),
        b'q' => params.strip_suffix(b" ").is_some_and(|f| optional(f, 6)),
        b'h' | b'l' => match params.strip_prefix(b"?") {
            None => decimal(params) == Some(4),
            Some(modes) => modes.split(|&b| b == b';').all(|f| {
                matches!(
                    decimal(f),
                    Some(
                        1 | 7
                            | 9
                            | 25
                            | 47
                            | 1000
                            | 1002
                            | 1003
                            | 1004
                            | 1005
                            | 1006
                            | 1015
                            | 1047
                            | 1049
                            | 2004
                    )
                )
            }),
        },
        b if b"ABCDEFGdIZ@PXLMST".contains(&b) => optional(params, u16::MAX),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn splits(input: &[u8], expected: &[u8]) {
        for cut in 0..=input.len() {
            let mut filter = TerminalFilter::default();
            let mut out = Vec::new();
            filter.feed(&input[..cut], &mut out);
            filter.feed(&input[cut..], &mut out);
            assert_eq!(out, expected, "split {cut} of {input:?}");
        }
        let mut filter = TerminalFilter::default();
        let mut out = Vec::new();
        for byte in input.chunks(1) {
            filter.feed(byte, &mut out);
        }
        assert_eq!(out, expected);
    }

    #[test]
    fn complete_commands_only() {
        for command in [
            &b"\x1b(B"[..],
            b"\x1b)0",
            b"\x1b7",
            b"\x1b=",
            b"\x1b[65535G",
            b"\x1b[;H",
            b"\x1b[0;24r",
            b"\x1b[2J",
            b"\x1b[P",
            b"\x1b[;1;38;5;255;48;2;0;9;255m",
            b"\x1b[38:5:0;48:2:1:2:3;38:2::0:255:10;0m",
            b"\x1b[?25;1049;2004h",
            b"\x1b[4l",
            b"\x1b[6 q",
            b"\x1b[b",
            b"\x1b[0b",
            b"\x1b[4096b",
        ] {
            splits(command, command);
            for end in 1..command.len() {
                let mut out = Vec::new();
                TerminalFilter::default().feed(&command[..end], &mut out);
                assert!(out.is_empty(), "premature output at {end} of {command:?}");
            }
        }
        for command in [
            &b"\x1b(1"[..],
            b"\x1b[1;2A",
            b"\x1b[65536G",
            b"\x1b[;;H",
            b"\x1b[3J",
            b"\x1b[4097b",
            b"\x1b[1;48;2;0;256;1m",
            b"\x1b[38:2::1:2m",
            b"\x1b[6m",
            b"\x1b[?25;999h",
            b"\x1b[?999;25l",
            b"\x1b[4;4h",
            b"\x1b[7 q",
            b"\x1b[6n",
            b"\x1b[1\nm",
            b"\x1b#8",
        ] {
            splits(&[b"A", command, b"B"].concat(), b"AB");
        }
    }

    #[test]
    fn strings_cancellation_and_restart() {
        for intro in [b"\x1b]", b"\x1bP", b"\x1b_", b"\x1b^", b"\x1bX"] {
            let payload = b"\x9c\xc2\x9c\xd0\x9c\x1b[0mX";
            let bel: &[u8] = if intro == b"\x1b]" { b"" } else { b"\x07" };
            splits(
                &[intro.as_slice(), bel, payload, b"\x1b\x1b\\Y"].concat(),
                b"Y",
            );
            for cancel in [0x18, 0x1a] {
                splits(
                    &[intro.as_slice(), b"\x1b", &[cancel], b"\x1b[0mX"].concat(),
                    b"\x1b[0mX",
                );
            }
        }
        splits(b"\x1b]\x1b[0mX\x07Y", b"Y");
        splits(b"\x1b[3\x1b[0mX", b"\x1b[0mX");
        let mut filter = TerminalFilter::default();
        let mut out = Vec::new();
        filter.feed(b"\x1b]", &mut out);
        filter.feed(&[b'x'; 65536], &mut out);
        assert!(filter.command.is_empty());
        filter.feed(b"\x07Y", &mut out);
        assert_eq!(out, b"Y");
    }

    #[test]
    fn command_size_limit() {
        for digits in [253, 254, 255] {
            let input = [&b"\x1b["[..], &vec![b'0'; digits], b"mX"].concat();
            splits(&input, if digits == 253 { &input } else { b"X" });
        }
        for end in [&b"\x18X"[..], b"\x1aX", b"\x1b[0mX"] {
            let input = [&b"\x1b["[..], &[b'0'; 255], end].concat();
            splits(&input, if end[0] == 0x1b { end } else { b"X" });
        }
    }

    #[test]
    fn text_and_maximal_subparts() {
        let text = "Hi М界🦀\n\r\t\x08\x0e\x0f".as_bytes();
        splits(text, text);
        splits(b"\xe2\x82A", "�A".as_bytes());
        splits(b"\xe2\x82\x1b[0mX", "�\x1b[0mX".as_bytes());
        splits(b"\x9cX\xc2\x9cY", "�XY".as_bytes());
        splits(b"\xed\xa0\x80\xf4\x90\x80\x80", "�������".as_bytes());
        splits(b"\xe2\x82", b"");
        splits(b"\x00\x07\x7f\x18\x1aX", b"X");
    }
}
