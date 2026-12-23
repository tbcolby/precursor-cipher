//! Breaking the ciphers by trying keys and asking which result looks like English.
//!
//! "Looks like" is a sum over neighbouring letters: how much more often English has
//! that pair than chance would. The best key gives the best sum. It is a guess, and
//! the shorter the message the worse.

use zeroize::Zeroizing;

use crate::ciphers::{CipherKey, CipherType};

/// `PAIRS[a][b]`: 8 * log2 of how much likelier the letters `a` then `b` are in
/// English than in random letters, counted without spaces.
#[rustfmt::skip]
const PAIRS: [[i8; 26]; 26] = [
    [-30, 8, 12, 11, -42, 0, 6, -20, 3, -35, 3, 21, 8, 26, -37, 3, -39, 23, 17, 23, 1, 3, -6, -28, 7, -43],
    [-1, -39, -43, -33, 13, -51, -58, -53, -13, -13, -72, 4, -48, -65, -6, -28, -99, -13, -22, -32, 4, -42, -43, -99, 1, -78],
    [11, -53, -20, -44, 4, -34, -64, 16, -9, -78, 2, -4, -32, -57, 15, -39, -72, -2, -30, 8, -1, -52, -42, -99, -33, -87],
    [10, -2, -6, 3, 18, -3, -23, -15, 17, -21, -30, -4, -11, -13, 17, -15, -48, -6, 5, 10, -6, -17, 3, -65, -11, -60],
    [22, 2, 19, 26, 10, 13, -3, -3, 12, -22, -18, 12, 11, 24, 8, 7, -9, 28, 26, 23, -1, 5, 11, -3, 3, -46],
    [2, -32, -25, -29, 2, -1, -42, -37, 14, -56, -49, -13, -29, -31, 15, -32, -69, -5, -20, 7, -2, -36, -26, -80, -8, -71],
    [4, -22, -15, -19, 9, -12, -17, 7, 3, -46, -41, -11, -20, -9, -6, -24, -52, -8, -5, 3, -4, -23, -10, -74, -32, -51],
    [23, -23, -18, -22, 36, -20, -37, -25, 16, -52, -46, -9, -20, -28, 10, -25, -57, -15, -14, 6, -19, -28, -12, -80, -26, -56],
    [-1, -6, 3, 2, -3, 6, 6, -60, -54, -87, -13, 16, 5, 30, 17, -6, -46, 1, 22, 20, -55, -6, -53, -26, -74, -13],
    [-43, -99, -99, -68, -11, -83, -98, -93, -51, -95, -65, -87, -82, -99, -19, -78, -98, -99, -54, -99, -11, -99, -85, -99, -95, -99],
    [-15, -35, -32, -33, 7, -14, -32, -46, -4, -59, -62, -32, -38, -26, -24, -29, -78, -41, -7, -13, -30, -48, -15, -90, -26, -80],
    [11, -10, -16, 2, 21, -15, -31, -23, 15, -49, -34, 13, -19, -23, 11, -17, -56, -21, 0, 0, 2, -21, -9, -74, 10, -93],
    [17, -5, -26, -21, 15, -32, -43, -31, 0, -67, -47, -33, 2, -21, 7, 2, -73, -25, -11, -12, -11, -38, -17, -87, -33, -64],
    [15, -5, 7, 22, 17, -7, 22, -17, 6, -38, -20, -3, -13, -6, 16, -16, -49, -15, 11, 22, 1, -10, -5, -60, -2, -53],
    [3, 2, 0, 8, 0, 12, -7, -17, -4, -31, -13, 6, 15, 24, -3, 8, -50, 26, 5, 17, 17, 1, 13, -56, -26, -48],
    [7, -34, -34, -21, 9, -22, -48, -23, -5, -66, -58, 3, -32, -43, 4, -4, -82, 5, -18, 5, -8, -42, -21, -88, -17, -81],
    [-72, -84, -79, -99, -89, -60, -99, -83, -99, -98, -99, -67, -99, -74, -88, -91, -82, -83, -84, -77, -6, -99, -81, -99, -98, -99],
    [16, -13, -1, 2, 26, -8, -4, -17, 15, -38, 1, -9, 3, -2, 16, -13, -54, 5, 11, 13, -4, -16, 0, -63, 6, -58],
    [17, -9, 5, -4, 22, -3, -20, 9, 17, -35, -16, -5, -6, 3, 13, 3, -40, -10, 11, 23, 4, -18, 5, -67, -1, -44],
    [15, -7, 1, -8, 21, -6, -21, 37, 20, -42, -29, -5, -10, -18, 21, -11, -47, 4, 7, 11, -1, -19, 5, -60, 4, -64],
    [-2, -17, -6, -10, -3, -6, -8, -22, -8, -53, -44, 3, 3, 7, -26, -1, -73, 9, 16, 9, -41, -56, -15, -74, -55, -55],
    [6, -74, -61, -63, 13, -65, -72, -75, 5, -80, -81, -68, -61, -72, -15, -77, -99, -71, -61, -44, -78, -75, -64, -99, -76, -99],
    [7, -31, -28, -29, -7, -29, -46, 20, 16, -55, -50, -29, -28, -16, 4, -35, -70, -6, -9, -13, -35, -37, -17, -90, -36, -79],
    [-27, -63, -32, -54, -24, -46, -61, -41, -26, -99, -84, -49, -55, -63, -48, -23, -76, -60, -54, -13, -66, -66, -49, -74, -67, -90],
    [0, -10, -9, -11, -11, -14, -25, -17, -5, -45, -33, -13, -15, -9, 13, 1, -54, -16, 2, 4, -16, -26, -2, -69, -27, -55],
    [-40, -77, -76, -99, -12, -76, -99, -99, -38, -99, -99, -74, -88, -99, -43, -94, -85, -99, -61, -78, -93, -99, -80, -99, -46, -55],
];

/// Longest Vigenère key looked for.
const LONGEST_KEY: usize = 12;
/// What a key letter costs: a longer key can make anything look like English, so each
/// letter must earn 8 * log2(26).
const KEY_LETTER: i32 = 38;
/// How many guesses are kept.
pub const GUESSES: usize = 6;

pub struct Guess {
    pub key: CipherKey,
    /// 0 for random letters, 100 for the average English text.
    pub like_english: u8,
}

fn letters(text: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    out.extend(text.bytes().filter(u8::is_ascii_alphabetic).map(|b| b.to_ascii_uppercase() - b'A'));
    out
}

fn pair(a: u8, b: u8) -> i32 { PAIRS[a as usize][b as usize] as i32 }

fn score(letters: &[u8]) -> i32 { letters.windows(2).map(|w| pair(w[0], w[1])).sum() }

/// English prose scores about 8 to 9 a pair. `chance` is what the letters score in any
/// order: nothing for shifted ones, but a rail fence keeps the letters of English.
fn percent(score: i32, chance: i32, letters: usize) -> u8 {
    let pairs = letters.max(2) as i32 - 1;
    ((score - chance) * 100 / (8 * pairs - chance).max(1)).clamp(0, 100) as u8
}

/// The score to expect from these letters shuffled.
fn shuffled(letters: &[u8]) -> i32 {
    let n = letters.len().max(2) as i32;
    let all: i32 = letters.iter().map(|a| letters.iter().map(|b| pair(*a, *b)).sum::<i32>()).sum();
    (all / n).max(0)
}

/// The keys that make `cipher` text read most like English, best first. Empty for a
/// cipher without a key, and for a text with fewer than two letters.
pub fn guesses(cipher: CipherType, text: &str) -> Vec<Guess> {
    let c = letters(text);
    if c.len() < 2 {
        return Vec::new();
    }
    let chance = if cipher == CipherType::RailFence { shuffled(&c) } else { 0 };
    // Sort value, then the guess.
    let mut found: Vec<(i32, Guess)> = Vec::new();
    let mut add = |value: i32, key: Result<CipherKey, crate::ciphers::KeyError>| {
        if let Ok(key) = key {
            let plain = letters(&Zeroizing::new(key.decrypt(text)));
            found.push((value, Guess { like_english: percent(score(&plain), chance, plain.len()), key }));
        }
    };
    match cipher {
        CipherType::Caesar => (1..26).for_each(|s| {
            let plain: Zeroizing<Vec<u8>> = Zeroizing::new(c.iter().map(|l| (l + 26 - s) % 26).collect());
            add(score(&plain), CipherKey::caesar(s));
        }),
        CipherType::RailFence => (2..=10).for_each(|r| {
            if let Ok(key) = CipherKey::rail_fence(r) {
                let plain = letters(&Zeroizing::new(key.decrypt(text)));
                add(score(&plain), Ok(key));
            }
        }),
        CipherType::Vigenere => (1..=LONGEST_KEY.min(c.len() / 3)).for_each(|n| {
            let key = vigenere_key(&c, n);
            let plain: Zeroizing<Vec<u8>> = Zeroizing::new(c.iter().enumerate().map(|(i, l)| (l + 26 - key[i % n]) % 26).collect());
            let word: Zeroizing<String> = Zeroizing::new(key.iter().map(|k| (b'A' + k) as char).collect());
            add(score(&plain) - KEY_LETTER * n as i32, CipherKey::vigenere(&word));
        }),
        CipherType::Substitution => {
            let alphabet = substitution_key(&c);
            add(0, CipherKey::substitution(&alphabet));
        }
        CipherType::Rot13 | CipherType::Atbash => {}
    }
    found.sort_by_key(|(value, _)| -value);
    found.truncate(GUESSES);
    found.into_iter().map(|(_, g)| g).collect()
}

/// The best key of `n` letters: each letter in turn is set to what fits its neighbours
/// best, until nothing changes.
fn vigenere_key(c: &[u8], n: usize) -> Zeroizing<Vec<u8>> {
    // To begin with, by single letters: each column is a Caesar.
    let single: [i32; 26] = std::array::from_fn(|p| ENGLISH[p].ilog2() as i32 * 8 + ((ENGLISH[p] as i32 * 8) >> ENGLISH[p].ilog2()) - 8);
    let mut key: Zeroizing<Vec<u8>> = Zeroizing::new(
        (0..n)
            .map(|col| {
                let fit = |k: u8| c.iter().skip(col).step_by(n).map(|l| single[((l + 26 - k) % 26) as usize]).sum::<i32>();
                (0..26).max_by_key(|&k| fit(k)).unwrap_or(0)
            })
            .collect(),
    );
    for _ in 0..6 {
        let was = key.clone();
        for col in 0..n {
            let fit = |k: u8| {
                let plain = |i: usize| (c[i] + 26 - if i % n == col { k } else { key[i % n] }) % 26;
                (col..c.len())
                    .step_by(n)
                    .map(|i| {
                        let before = if i > 0 { pair(plain(i - 1), plain(i)) } else { 0 };
                        before + if i + 1 < c.len() { pair(plain(i), plain(i + 1)) } else { 0 }
                    })
                    .sum::<i32>()
            };
            let best = (0..26).max_by_key(|&k| fit(k)).unwrap_or(0);
            key[col] = best;
        }
        if *key == *was {
            break;
        }
    }
    key
}

/// The alphabet that fits best: begin by matching the commonest letters, then swap any
/// two that make it better, from several beginnings.
fn substitution_key(c: &[u8]) -> Zeroizing<String> {
    const STARTS: usize = 12;
    let mut pairs = Zeroizing::new([[0i32; 26]; 26]);
    let mut count = [0u32; 26];
    c.windows(2).for_each(|w| pairs[w[0] as usize][w[1] as usize] += 1);
    c.iter().for_each(|l| count[*l as usize] += 1);
    let mut by_count: [u8; 26] = std::array::from_fn(|i| i as u8);
    by_count.sort_by_key(|l| std::cmp::Reverse(count[*l as usize]));
    let mut by_use: [u8; 26] = std::array::from_fn(|i| i as u8);
    by_use.sort_by_key(|p| std::cmp::Reverse(ENGLISH[*p as usize]));
    // `plain[cipher letter]`.
    let mut first = [0u8; 26];
    (0..26).for_each(|i| first[by_count[i] as usize] = by_use[i]);
    // What swapping what `x` and `y` stand for would add to the score.
    let gain = |plain: &[u8; 26], x: usize, y: usize| -> i32 {
        let (px, py) = (plain[x], plain[y]);
        let mut sum = 0;
        for o in (0..26).filter(|&o| o != x && o != y && count[o] > 0) {
            let po = plain[o];
            sum += (pairs[x][o] - pairs[y][o]) * (pair(py, po) - pair(px, po));
            sum += (pairs[o][x] - pairs[o][y]) * (pair(po, py) - pair(po, px));
        }
        sum + (pairs[x][x] - pairs[y][y]) * (pair(py, py) - pair(px, px)) + (pairs[x][y] - pairs[y][x]) * (pair(py, px) - pair(px, py))
    };
    let whole = |plain: &[u8; 26]| -> i32 { (0..26).map(|a| (0..26).map(|b| pairs[a][b] * pair(plain[a], plain[b])).sum::<i32>()).sum() };
    let mut best = (i32::MIN, first);
    // Other beginnings differ by a few swaps. Not secret and not random: the same
    // message always gives the same guess.
    let mut mix = 1u32;
    for start in 0..STARTS {
        let mut plain = if start == 0 { first } else { best.1 };
        for _ in 0..(if start == 0 { 0 } else { 8 }) {
            mix = mix.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            plain.swap((mix >> 16) as usize % 26, (mix >> 24) as usize % 26);
        }
        loop {
            let mut better = false;
            for x in 0..26 {
                for y in x + 1..26 {
                    if count[x] + count[y] == 0 {
                        continue;
                    }
                    if gain(&plain, x, y) > 0 {
                        plain.swap(x, y);
                        better = true;
                    }
                }
            }
            if !better {
                break;
            }
        }
        let s = whole(&plain);
        if s > best.0 {
            best = (s, plain);
        }
    }
    let mut table = Zeroizing::new([0u8; 26]);
    (0..26).for_each(|i| table[best.1[i] as usize] = b'A' + i as u8);
    Zeroizing::new(table.iter().map(|b| *b as char).collect())
}

/// How often each letter turns up in English, in ten-thousandths.
pub const ENGLISH: [u32; 26] =
    [817, 149, 278, 425, 1270, 223, 202, 609, 697, 15, 77, 403, 241, 675, 751, 193, 10, 599, 633, 906, 276, 98, 236, 15, 197, 7];

/// A message to try a cipher on, and the key it is hidden with when decrypting.
pub fn practice(cipher: CipherType, decrypt: bool) -> String {
    let (number, word, text) = match cipher {
        CipherType::Caesar => (7, "", "The harbour master keeps two ledgers. Ask to see the green one."),
        CipherType::Rot13 => (0, "", "The cat has known about the spare key for years."),
        CipherType::Atbash => (0, "", "Leave the lantern lit and the back door on the latch."),
        CipherType::Vigenere => (
            0,
            "PEBBLE",
            "When the tide goes out you can walk to the island and back again before supper. Take a coat and tell nobody but the lighthouse keeper where you have gone.",
        ),
        CipherType::Substitution => (
            0,
            "QMTZHVXBRJWDNKSOYACUELFPGI",
            "There was once a gardener who planted a clock in the middle of the lawn. It never told the right time, but the roses around it opened every morning at seven, and nobody in the house was late again.",
        ),
        CipherType::RailFence => (4, "", "The map is folded inside the piano stool under the old songs"),
    };
    match CipherKey::new(cipher, number, word) {
        Ok(k) if decrypt => k.encrypt(text),
        _ => text.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXTS: [&str; 6] = [
        "It rained all night and in the morning the river had come up over the bridge, so the children stayed at home and built a boat out of the kitchen table.",
        "My grandmother said that a good soup needs three things: an onion, some patience, and a person who is hungry enough to wait for it.",
        "The last train left without us. We walked along the track under more stars than I had ever seen, and nobody thought to complain.",
        "Please send the second box of books to the school before Friday, because the teacher has already promised them to the older pupils.",
        "She learned to play the violin from a neighbour who had only four fingers on one hand and never once mentioned it to her.",
        "Every winter the lake freezes and the whole village comes out to skate, even the baker, who is not very good at stopping.",
    ];

    #[test]
    fn caesar_and_rails_are_always_broken() {
        for text in TEXTS {
            for s in 1..26 {
                let k = CipherKey::caesar(s).unwrap();
                assert!(guesses(CipherType::Caesar, &k.encrypt(text))[0].key == k, "{s}");
                // Short ones too.
                let short: String = text.chars().take(24).collect();
                assert!(guesses(CipherType::Caesar, &k.encrypt(&short))[0].key == k, "{s} {short}");
            }
            for r in 2..=10 {
                let k = CipherKey::rail_fence(r).unwrap();
                assert!(guesses(CipherType::RailFence, &k.encrypt(text))[0].key == k, "{r}");
            }
        }
    }

    #[test]
    fn vigenere_is_broken_with_enough_text() {
        let (mut right, mut all) = (0, 0);
        for text in TEXTS {
            for word in ["LEMON", "KEY", "HARBOUR", "MARIGOLD", "OX", "TEA"] {
                let k = CipherKey::vigenere(word).unwrap();
                right += (guesses(CipherType::Vigenere, &k.encrypt(text))[0].key == k) as usize;
                all += 1;
            }
        }
        println!("vigenere: {right} of {all}");
        assert!(right * 10 >= all * 9, "{right} of {all}");
    }

    #[test]
    fn substitution_is_mostly_broken() {
        let mut good = 0;
        for text in TEXTS {
            for key in ["QWERTYUIOPASDFGHJKLZXCVBNM", "ZEBRASCDFGHIJKLMNOPQTUVWXY", "QMTZHVXBRJWDNKSOYACUELFPGI"] {
                let k = CipherKey::substitution(key).unwrap();
                let g = guesses(CipherType::Substitution, &k.encrypt(text));
                let back = g[0].key.decrypt(&k.encrypt(text));
                let same = back.chars().zip(text.chars()).filter(|(a, b)| a == b).count();
                good += (same * 100 >= text.len() * 80) as usize;
            }
        }
        println!("substitution: {good} of 18");
        assert!(good >= 6, "{good} of 18");
    }

    #[test]
    fn practice_messages_can_be_broken() {
        for cipher in [CipherType::Caesar, CipherType::Vigenere, CipherType::RailFence, CipherType::Substitution] {
            let hidden = practice(cipher, true);
            assert!(hidden.len() <= crate::ui::MAX_INPUT, "{cipher:?} {}", hidden.len());
            let g = guesses(cipher, &hidden);
            let (got, want) = (g[0].key.decrypt(&hidden), practice(cipher, false));
            if cipher == CipherType::Substitution {
                // Nearly: rare letters are left for the reader.
                let same = got.chars().zip(want.chars()).filter(|(a, b)| a == b).count();
                assert!(same * 100 >= want.len() * 75, "{got}");
            } else {
                assert_eq!(got, want, "{cipher:?}");
            }
            assert!(g[0].like_english > 70, "{cipher:?} {}", g[0].like_english);
        }
    }

    #[test]
    fn nothing_to_go_on() {
        for cipher in CipherType::ALL {
            for text in ["", "7", "a", "ab", "zzzz zzzz", "?!?!", "\u{e9}\u{e9}\u{e9}"] {
                for g in guesses(cipher, text) {
                    assert!(g.like_english <= 100);
                }
            }
        }
        assert!(guesses(CipherType::Rot13, "Uryyb jbeyq").is_empty());
    }
}
