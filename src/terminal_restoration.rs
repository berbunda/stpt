//! Handoff record for one emulator. Input is complete, PJ003-validated output.
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct Restoration {
    pub(crate) initial_visibility: Option<bool>,
    #[cfg(windows)]
    pub(crate) initial_console_attributes: Option<u16>,
    private: BTreeSet<u16>,
    alternate: Option<u16>,
    keypad: bool,
    insert: bool,
    style: bool,
    margins: bool,
    attributes: bool,
    designation: [bool; 2],
    shift: bool,
}

impl Restoration {
    #[cfg(windows)]
    pub(crate) fn console_attributes_to_restore(&self) -> Option<u16> {
        self.initial_console_attributes.filter(|_| self.attributes)
    }

    pub(crate) fn delivered(&mut self, mut bytes: &[u8]) {
        while let Some((&byte, rest)) = bytes.split_first() {
            bytes = rest;
            match byte {
                14 | 15 => self.shift = true,
                0x1b => {
                    let Some((&esc, tail)) = bytes.split_first() else {
                        break;
                    };
                    bytes = tail;
                    match esc {
                        b'=' | b'>' => self.keypad = true,
                        b'(' | b')' => {
                            self.designation[usize::from(esc == b')')] = true;
                            bytes = &bytes[1..];
                        }
                        b'[' => {
                            let end = bytes
                                .iter()
                                .position(|b| (0x40..=0x7e).contains(b))
                                .expect("only complete validated controls are delivered");
                            self.csi(&bytes[..end], bytes[end]);
                            bytes = &bytes[end + 1..];
                        }
                        // DECRC can restore rendition, character sets and autowrap.
                        b'8' => {
                            self.attributes = true;
                            self.designation = [true; 2];
                            self.shift = true;
                            self.private.insert(7);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }

    fn csi(&mut self, parameters: &[u8], final_byte: u8) {
        match final_byte {
            b'h' | b'l' => {
                if let Some(fields) = parameters.strip_prefix(b"?") {
                    for field in fields.split(|&b| b == b';') {
                        let mode = crate::terminal_filter::decimal(field).expect("validated mode");
                        if matches!(mode, 47 | 1047 | 1049) {
                            self.alternate = (final_byte == b'h').then_some(mode);
                        } else {
                            self.private.insert(mode);
                        }
                    }
                } else {
                    self.insert = true;
                }
            }
            b'm' => self.attributes = true,
            b'q' => self.style = true,
            b'r' => self.margins = true,
            _ => {}
        }
    }

    pub(crate) fn cleanup(&self) -> Vec<u8> {
        use std::io::Write;
        let mut out = Vec::new();
        if let Some(mode) = self.alternate {
            write!(out, "\x1b[?{mode}l").unwrap();
        }
        for &mode in &self.private {
            let on = mode == 7 || (mode == 25 && self.initial_visibility.unwrap_or(true));
            write!(out, "\x1b[?{mode}{}", if on { 'h' } else { 'l' }).unwrap();
        }
        for (affected, reset) in [
            (self.keypad, b"\x1b>".as_slice()),
            (self.insert, b"\x1b[4l"),
            (self.style, b"\x1b[0 q"),
            (self.margins, b"\x1b[r"),
            (self.attributes, b"\x1b[0m"),
            (self.designation[0], b"\x1b(B"),
            (self.designation[1], b"\x1b)B"),
            (self.shift, b"\x0f"),
        ] {
            if affected {
                out.extend_from_slice(reset);
            }
        }
        out
    }
}
