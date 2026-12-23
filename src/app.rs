//! Drawing, storage and TRNG plumbing for Cipher Workshop. All decisions are
//! made by `cipher_workshop_core::Ui`; this file maps keys to it, carries out
//! its effects, and draws its state.

use cipher_workshop_core::breaker::ENGLISH;
use cipher_workshop_core::ciphers::frequency_hint;
use cipher_workshop_core::record::{is_record_key, key_line, show_spaces};
use cipher_workshop_core::{CipherType, Effect, Entropy, EntropyError, Input, KeyKind, Mode, Record, Saved, Screen, Ui};
use gam::menu::Point;
use gam::GlyphStyle;
use precursor_appkit::keys::Key;
use precursor_appkit::layout::{rows_that_fit, ListState};
use precursor_appkit::rng::Trng;
use precursor_appkit::screen::{Screen as Canvas, MARGIN};
use precursor_appkit::store::Store;
use zeroize::Zeroizing;

/// PDDB dictionary. One key per saved message (`m.<16 hex>`).
pub const DICT: &str = "cipher.data";

/// Width of a Monospace character with its gap, in pixels.
const MONO_W: isize = 8;

#[derive(PartialEq, Eq)]
pub enum Action {
    Stay,
    Leave,
}

/// The hardware TRNG as a fallible core entropy source (used only to name
/// saved records). An IPC error means the message isn't saved.
struct TrngSource<'a>(&'a Trng);

impl Entropy for TrngSource<'_> {
    fn try_u32(&mut self) -> Result<u32, EntropyError> { self.0.try_u32().map_err(|_| EntropyError) }
}

fn to_input(key: Key) -> Input {
    match key {
        Key::Up => Input::Up,
        Key::Down => Input::Down,
        Key::Left => Input::Left,
        Key::Right => Input::Right,
        Key::Enter => Input::Enter,
        Key::Backspace => Input::Backspace,
        Key::F(n) => Input::F(n),
        Key::Char(c) => Input::Char(c),
    }
}

pub struct App {
    /// The list of records could not be read (storage was busy): ask again.
    unlisted: bool,
    /// Some record could not be read: ask again when the app comes back to the front.
    unread: bool,
    canvas: Canvas,
    store: Store,
    trng: Trng,
    ui: Ui,
    select_list: ListState,
    saved_list: ListState,
    visible_rows: usize,
}

impl App {
    pub fn new(xns: &xous_names::XousNames, canvas: Canvas, store: Store) -> Self {
        let trng = Trng::new(xns).expect("can't connect to TRNG");
        let mut app = Self {
            unlisted: false, unread: false, canvas,
            store,
            trng,
            ui: Ui::new(),
            select_list: ListState::default(),
            saved_list: ListState::default(),
            visible_rows: 1,
        };
        app.reload();
        app
    }

    pub fn screen(&self) -> &Canvas { &self.canvas }

    /// (Re)load saved messages. Runs at start and whenever a basis is locked
    /// or unlocked, so nothing from a just-locked basis stays in memory or on
    /// screen. Unreadable records are counted and never rewritten.
    pub fn reload(&mut self) {
        let mut saved = Vec::new();
        let mut unreadable = 0;
        (self.unlisted, self.unread) = (false, false);
        match self.store.keys() {
            Ok(names) => {
                for name in names.into_iter().filter(|n| is_record_key(n)) {
                    match self.store.read_bytes(&name) {
                        Ok(Some(bytes)) => {
                            let bytes = Zeroizing::new(bytes);
                            match Record::parse(&bytes) {
                                Ok(record) => saved.push(Saved { key: name, record }),
                                Err(e) => {
                                    log::warn!("record {} unreadable: {:?}", name, e);
                                    unreadable += 1;
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            self.unread = true;
                            log::warn!("couldn't read {}: {:?}", name, e.kind());
                            unreadable += 1;
                        }
                    }
                }
            }
            Err(e) => {
                self.unlisted = true;
                log::error!("couldn't list keys: {:?}", e.kind());
                self.ui.status = "Storage was busy: saved messages not shown. Press a key.".into();
            }
        }
        self.ui.set_saved(saved, unreadable);
        self.draw();
    }

    pub fn on_key(&mut self, key: Key) -> Action {
        // Never go on as if nothing were stored.
        if self.unlisted && !matches!(key, Key::Backspace | Key::F(4)) {
            self.ui.status.clear();
            self.reload();
            if self.unlisted {
                return Action::Stay;
            }
        }
        // The one search that takes most of a second: say so first.
        if key == Key::F(3) && self.ui.screen == Screen::Key && self.ui.mode == Mode::Decrypt && self.ui.cipher == CipherType::Substitution {
            self.ui.status = "Trying alphabets…".into();
            self.draw();
        }
        match self.ui.on_key(to_input(key), &mut TrngSource(&self.trng)) {
            Effect::None => {}
            Effect::Leave => return Action::Leave,
            Effect::Save(key, record) => self.save(key, record),
            Effect::Delete(key) => match self.store.delete(&key) {
                Ok(()) => self.ui.on_deleted(&key),
                Err(e) => {
                    log::error!("delete failed: {:?}", e.kind());
                    self.ui.on_delete_failed(&e.kind().to_string());
                }
            },
        }
        Action::Stay
    }

    fn save(&mut self, key: String, record: Record) {
        let bytes = match serde_json::to_vec(&record) {
            Ok(b) => Zeroizing::new(b),
            Err(_) => {
                self.ui.on_save_failed("encoding");
                return;
            }
        };
        match self.store.write_bytes(&key, &bytes) {
            Ok(()) => {
                let basis = self.store.basis_of(&key).ok().flatten();
                self.ui.on_saved(key, record, basis.as_deref());
            }
            Err(e) => {
                log::error!("save failed: {:?}", e.kind());
                self.ui.on_save_failed(&e.kind().to_string());
            }
        }
    }

    pub fn on_foreground(&mut self) {
        self.canvas.refresh_size();
        if self.unlisted || self.unread {
            self.ui.status.clear();
            self.reload();
        }
        self.draw();
    }

    fn footer_and_status(&self, hint: &str) -> isize {
        let bottom = self.canvas.footer(hint);
        if self.ui.status.is_empty() {
            return bottom;
        }
        let h = self.canvas.line_height(GlyphStyle::Small);
        self.canvas.text(bottom - h, GlyphStyle::Small, &self.ui.status);
        bottom - h
    }

    /// Wrapped text in a box from `y` to `bottom`. Returns the next free y.
    fn para(&self, y: isize, bottom: isize, style: GlyphStyle, text: &str) -> isize {
        if y >= bottom {
            return y;
        }
        let w = self.canvas.size().x;
        y + self.canvas.text_in(Point::new(MARGIN, y), Point::new(w - MARGIN, bottom), style, text) + 4
    }

    /// A message in fixed-width type. The rail fence moves spaces, so there
    /// each one is drawn as a dot.
    fn message(&self, y: isize, bottom: isize, cipher: CipherType, text: &str) {
        if cipher == CipherType::RailFence {
            let cols = (self.canvas.size().x - 2 * MARGIN - 1) / MONO_W;
            let y = self.para(y, bottom, GlyphStyle::Monospace, &Zeroizing::new(show_spaces(text, cols.max(1) as usize)));
            if text.contains(' ') {
                self.para(y, bottom, GlyphStyle::Small, "· is a space");
            }
        } else {
            self.para(y, bottom, GlyphStyle::Monospace, text);
        }
    }

    pub fn draw(&mut self) {
        self.canvas.clear();
        match self.ui.screen {
            Screen::Select => self.draw_select(),
            Screen::Input => self.draw_input(),
            Screen::Key => self.draw_key(),
            Screen::Break => self.draw_break(),
            Screen::Output => self.draw_output(),
            Screen::Frequency => self.draw_frequency(),
            Screen::Saved => self.draw_saved(),
            Screen::View => self.draw_view(),
            Screen::ConfirmDelete => self.draw_confirm(),
        }
        self.canvas.flush();
    }

    fn draw_select(&mut self) {
        let top = self.canvas.header(&format!("Cipher Workshop · {}", self.ui.mode.label()));
        let bottom = self.footer_and_status("⏎ pick · M encrypt/decrypt · S saved · Backspace quit");
        let labels: Vec<&str> = CipherType::ALL.iter().map(|c| c.label()).collect();
        // Leave room under the list for the description of the highlighted cipher.
        let info_h = 4 * self.canvas.line_height(GlyphStyle::Small);
        self.select_list.selected = self.ui.cursor;
        self.select_list.clamp(labels.len(), labels.len());
        let rows = self.canvas.list(top, bottom - info_h, &labels, &self.select_list).max(1);
        let row_h = self.canvas.line_height(GlyphStyle::Regular) + 4;
        let c = CipherType::ALL[self.ui.cursor];
        let y = top + rows.min(labels.len()) as isize * row_h + 6;
        let y = self.para(y, bottom, GlyphStyle::Small, c.description());
        self.para(y, bottom, GlyphStyle::Small, &format!("Weakness: {}", c.weakness()));
    }

    fn draw_input(&self) {
        let c = self.ui.cipher;
        let what = match self.ui.mode {
            Mode::Encrypt => "plaintext",
            Mode::Decrypt => "ciphertext",
        };
        let mut y = self.canvas.header(&format!("{} · {}", c.label(), self.ui.mode.label()));
        let bottom = self.footer_and_status("type · ⏎ next · F4 back");
        y += self.canvas.text(y, GlyphStyle::Small, &format!("Type the {} ({}/200){}:", what, self.ui.input.len(), if self.ui.input.is_empty() { ", or press Enter for one" } else { "" }));
        let mut shown = Zeroizing::new(String::with_capacity(self.ui.input.len() + 1));
        shown.push_str(&self.ui.input);
        shown.push('_');
        let y = self.para(y, bottom - 60, GlyphStyle::Monospace, &shown);
        self.para(y + 8, bottom, GlyphStyle::Small, &format!("Weakness: {}", c.weakness()));
    }

    fn draw_key(&self) {
        let c = self.ui.cipher;
        let mut y = self.canvas.header(&format!("{} · key", c.label()));
        y += self.canvas.text(y, GlyphStyle::Small, c.key_hint());
        y += 4;
        match c.key_kind() {
            KeyKind::Number { .. } => {
                let bottom = self.footer_and_status(match self.ui.mode {
                    Mode::Encrypt => "←→ or digits · ⏎ run · Backspace back",
                    Mode::Decrypt => "←→ turn · ⏎ run · F3 break it · Backspace back",
                });
                let name = if c == CipherType::Caesar { "Shift" } else { "Rails" };
                y += self.canvas.text(y, GlyphStyle::Bold, &format!("{}:  ◂ {} ▸", name, self.ui.number));
                if c == CipherType::Caesar {
                    y = self.draw_alphabets(y + 4);
                } else {
                    y = self.draw_rails(y + 4);
                }
                let label = match self.ui.mode {
                    Mode::Encrypt => "Your message becomes:",
                    Mode::Decrypt => "Turn until this reads as words:",
                };
                y += self.canvas.text(y + 10, GlyphStyle::Small, label) + 10;
                self.message(y, bottom, c, &Zeroizing::new(self.ui.preview()));
            }
            KeyKind::Letters { max } => {
                let bottom = self.footer_and_status(match self.ui.mode {
                    Mode::Encrypt => "letters · ⏎ run · F4 back",
                    Mode::Decrypt => "letters · ⏎ run · F3 break it · F4 back",
                });
                let mut shown = Zeroizing::new(String::with_capacity(self.ui.key_text.len() + 1));
                shown.push_str(&self.ui.key_text);
                shown.push('_');
                y = self.para(y, bottom, GlyphStyle::Monospace, &shown);
                y += self.canvas.text(y, GlyphStyle::Small, &format!("{}/{} letters", self.ui.key_text.len(), max));
                if c == CipherType::Substitution && self.ui.key_text.len() < 26 {
                    self.para(y, bottom, GlyphStyle::Small, &format!("Still needed: {}", self.ui.missing_letters()));
                }
            }
            KeyKind::None => {
                self.footer_and_status("Backspace back");
            }
        }
    }

    /// The alphabet over the shifted one, sliding as the dial turns.
    fn draw_alphabets(&self, y: isize) -> isize {
        const STEP: isize = 12;
        let s = &self.canvas;
        let h = s.line_height(GlyphStyle::Monospace);
        let x = |i: isize| MARGIN + 4 + i * STEP;
        for i in 0..26 {
            let cipher = (b'A' + (i as u8 + self.ui.number) % 26) as char;
            for (row, c) in [(0, (b'a' + i as u8) as char), (1, cipher)] {
                let p = Point::new(x(i), y + 3 + row * (h + 5));
                s.text_in(p, Point::new(p.x + STEP + 6, p.y + h), GlyphStyle::Monospace, c.encode_utf8(&mut [0; 4]));
            }
        }
        // A window on the first pair, and where the alphabet starts again.
        let end = y + 2 * h + 10;
        s.frame(Point::new(x(0) - 3, y), Point::new(x(1) - 4, end), 1);
        let turn = x(26 - self.ui.number as isize) - 3;
        s.line(Point::new(turn, y + h + 6), Point::new(turn, end));
        s.line(Point::new(MARGIN, y + h + 5), Point::new(x(26), y + h + 5));
        end + 2
    }

    /// The first characters of the plain message on their rails.
    fn draw_rails(&self, y: isize) -> isize {
        let s = &self.canvas;
        let plain = match self.ui.mode {
            Mode::Encrypt => Zeroizing::new(self.ui.input.clone()),
            Mode::Decrypt => Zeroizing::new(self.ui.preview()),
        };
        let rails = self.ui.number.max(2) as isize;
        let (step, down) = (11, 13);
        let cycle = 2 * (rails - 1);
        let at = |i: isize| {
            let p = i % cycle;
            Point::new(MARGIN + 6 + i * step, y + down * if p < rails { p } else { cycle - p })
        };
        for (i, c) in plain.chars().take(28).enumerate() {
            let p = at(i as isize);
            let c = if c == ' ' { '·' } else { c };
            s.text_in(p, Point::new(p.x + step + 6, p.y + down), GlyphStyle::Small, c.encode_utf8(&mut [0; 4]));
        }
        y + rails * down + 4
    }

    /// The likeliest keys with what they make of the message.
    fn draw_break(&self) {
        let s = &self.canvas;
        let c = self.ui.cipher;
        let top = s.header(&format!("{} · likely keys", c.label()));
        let bottom = self.footer_and_status("↑↓ look · ⏎ use this key · Backspace back");
        let (small, h) = (s.line_height(GlyphStyle::Small), s.line_height(GlyphStyle::Regular) + 6);
        let right = s.size().x - MARGIN;
        s.text(top, GlyphStyle::Small, "Bars: how much the result reads like English.");
        let mut y = top + small + 4;
        for (i, g) in self.ui.guesses.iter().enumerate() {
            let words = Zeroizing::new(key_line(&Zeroizing::new(g.key.describe())));
            let shown: Zeroizing<String> = Zeroizing::new(words.chars().take(26).collect());
            s.text_in(Point::new(MARGIN + 6, y + 3), Point::new(right - 104, y + h - 2), GlyphStyle::Regular, &shown);
            s.frame(Point::new(right - 102, y + 6), Point::new(right - 4, y + h - 7), 1);
            s.fill(Point::new(right - 102, y + 6), Point::new(right - 102 + 98 * g.like_english as isize / 100, y + h - 7), gam::menu::PixelColor::Dark);
            if i == self.ui.guess {
                s.frame(Point::new(MARGIN, y), Point::new(right, y + h - 1), 1);
            }
            y += h;
        }
        y += 8;
        let letters = self.ui.input.chars().filter(char::is_ascii_alphabetic).count();
        let note = match c {
            CipherType::Substitution => "The common letters first, the rare ones by eye: some may still be wrong.",
            _ if letters < 40 => "A short message: take this as a guess.",
            _ => "",
        };
        if !note.is_empty() {
            y = self.para(y, bottom, GlyphStyle::Small, note);
        }
        self.message(y, bottom, c, &Zeroizing::new(self.ui.guess_preview()));
    }

    fn draw_output(&self) {
        let c = self.ui.cipher;
        let mut y = self.canvas.header(&format!("{} · {}ed", c.label(), self.ui.mode.label()));
        let bottom = self.footer_and_status("F letter count · S save · R reverse · Backspace new");
        let (in_label, out_label) = match self.ui.mode {
            Mode::Encrypt => ("Plain:", "Cipher:"),
            Mode::Decrypt => ("Cipher:", "Plain:"),
        };
        let key = Zeroizing::new(key_line(&Zeroizing::new(self.ui.key_info())));
        y += self.canvas.text(y, GlyphStyle::Small, &key);
        let half = y + (bottom - y) / 2;
        y += self.canvas.text(y, GlyphStyle::Small, in_label);
        self.message(y, half - 4, c, &self.ui.input);
        self.canvas.line(Point::new(MARGIN, half - 2), Point::new(self.canvas.size().x - MARGIN, half - 2));
        let y = half + self.canvas.text(half, GlyphStyle::Small, out_label);
        self.message(y, bottom, c, &self.ui.output);
    }

    fn draw_frequency(&mut self) {
        let top = self.canvas.header("Letter frequency (ciphertext)");
        let small = self.canvas.line_height(GlyphStyle::Small);
        let bottom = self.canvas.size().y - small - 6; // where the footer will start
        let y = self.para(top, bottom, GlyphStyle::Small, &format!("{} The upright marks are plain English.", frequency_hint(&self.ui.freq)));
        // Close the rows up a little if that lets the whole alphabet fit.
        let mono = self.canvas.line_height(GlyphStyle::Monospace);
        let row_h = if (bottom - y) / 26 >= 14 { mono.min((bottom - y) / 26) } else { mono };
        let visible = rows_that_fit(bottom - y, row_h).clamp(1, 26);
        self.ui.freq_visible = visible;
        self.ui.freq_top = self.ui.freq_top.min(26 - visible);
        self.canvas.footer(if visible < 26 { "↑↓ scroll · Backspace back" } else { "Backspace back" });
        let total: u32 = self.ui.freq.iter().sum();
        // What English would have, on the same scale; ENGLISH is in ten-thousandths.
        let most = self.ui.freq.iter().copied().max().unwrap_or(0) * 10_000;
        let max = most.max(ENGLISH[4] * total).max(1) as isize;
        let left = MARGIN + 6 * MONO_W;
        let room = self.canvas.size().x - MARGIN - left;
        let mut bars = Vec::new();
        for (row, i) in (self.ui.freq_top..(self.ui.freq_top + visible).min(26)).enumerate() {
            let (n, y) = (self.ui.freq[i], y + row as isize * row_h);
            let count = if n > 0 { n.to_string() } else { "-".into() };
            self.canvas.text(y, GlyphStyle::Monospace, &format!("{} {count:>3}", (b'A' + i as u8) as char));
            let usual = left + room * (ENGLISH[i] * total) as isize / max;
            if total > 0 {
                bars.push((Point::new(usual, y + 1), Point::new(usual + 1, y + row_h - 2)));
            }
            if n > 0 {
                bars.push((Point::new(left, y + 3), Point::new(left + (room * (n * 10_000) as isize / max).max(2), y + row_h - 3)));
            }
        }
        self.canvas.fill_rects(bars, gam::menu::PixelColor::Dark);
    }

    fn draw_saved(&mut self) {
        let n = self.ui.saved.len();
        let top = self.canvas.header(&format!("Saved messages ({n})"));
        let mut bottom = self.footer_and_status("⏎ view · D delete · Backspace back");
        if self.ui.unreadable > 0 {
            let h = self.canvas.line_height(GlyphStyle::Small);
            self.canvas.text(bottom - h, GlyphStyle::Small, &format!("{} unreadable record(s) left untouched", self.ui.unreadable));
            bottom -= h;
        }
        if n == 0 {
            self.canvas.text(top + 10, GlyphStyle::Regular, "Nothing saved. Press S on a result.");
            return;
        }
        let labels: Vec<String> = self.ui.saved.iter().map(|s| s.record.title(18)).collect();
        self.saved_list.selected = self.ui.saved_cursor;
        self.saved_list.clamp(n, self.visible_rows);
        self.visible_rows = self.canvas.list(top, bottom, &labels, &self.saved_list).max(1);
    }

    fn draw_view(&self) {
        let Some(s) = self.ui.selected() else { return };
        let r = &s.record;
        let mut y = self.canvas.header(r.cipher.label());
        let bottom = self.footer_and_status("D delete · Backspace back");
        y += self.canvas.text(y, GlyphStyle::Small, &Zeroizing::new(r.key_line()));
        let half = y + (bottom - y) / 2;
        y += self.canvas.text(y, GlyphStyle::Small, "Plain:");
        self.message(y, half - 4, r.cipher, &r.plaintext);
        self.canvas.line(Point::new(MARGIN, half - 2), Point::new(self.canvas.size().x - MARGIN, half - 2));
        let y = half + self.canvas.text(half, GlyphStyle::Small, "Cipher:");
        self.message(y, bottom, r.cipher, &r.ciphertext);
    }

    fn draw_confirm(&self) {
        let Some(s) = self.ui.selected() else { return };
        let mut y = self.canvas.header("Delete saved message?");
        let bottom = self.footer_and_status("Y delete · any other key cancels");
        y += self.canvas.text(y, GlyphStyle::Regular, &s.record.title(24));
        y += 6;
        self.para(
            y,
            bottom,
            GlyphStyle::Small,
            "Removes the PDDB key. Old flash pages are not overwritten immediately.",
        );
    }
}
