//! BIP39 Mnemonic implementation

use core::fmt;
use core::str::FromStr;

use crate::bip32::ExtendedPrivKey;
use crate::error::{Error, Result};
#[cfg(feature = "bincode")]
use bincode_derive::{Decode, Encode};
use bip39 as bip39_crate;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod compat;
mod dash_core;

pub use compat::{MnemonicCompat, MnemonicError, Portability, WalletMnemonic};
pub use dash_core::{
    core_check, core_check_passphrase, core_seed, DashCoreMnemonic,
    CORE_LEGACY_MAX_PASSPHRASE_BYTES, CORE_LONG_MAX_PASSPHRASE_BYTES, CORE_MAX_PASSPHRASE_BYTES,
    CORE_SALT_MAX_BYTES,
};

/// Language for mnemonic generation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "bincode", derive(Encode, Decode))]
pub enum Language {
    English,
    ChineseSimplified,
    ChineseTraditional,
    Czech,
    French,
    Italian,
    Japanese,
    Korean,
    Portuguese,
    Spanish,
}

impl From<Language> for bip39_crate::Language {
    fn from(lang: Language) -> Self {
        match lang {
            Language::English => bip39_crate::Language::English,
            Language::ChineseSimplified => bip39_crate::Language::SimplifiedChinese,
            Language::ChineseTraditional => bip39_crate::Language::TraditionalChinese,
            Language::Czech => bip39_crate::Language::Czech,
            Language::French => bip39_crate::Language::French,
            Language::Italian => bip39_crate::Language::Italian,
            Language::Japanese => bip39_crate::Language::Japanese,
            Language::Korean => bip39_crate::Language::Korean,
            Language::Portuguese => bip39_crate::Language::Portuguese,
            Language::Spanish => bip39_crate::Language::Spanish,
        }
    }
}

impl From<bip39_crate::Language> for Language {
    fn from(lang: bip39_crate::Language) -> Self {
        match lang {
            bip39_crate::Language::English => Language::English,
            bip39_crate::Language::SimplifiedChinese => Language::ChineseSimplified,
            bip39_crate::Language::TraditionalChinese => Language::ChineseTraditional,
            bip39_crate::Language::Czech => Language::Czech,
            bip39_crate::Language::French => Language::French,
            bip39_crate::Language::Italian => Language::Italian,
            bip39_crate::Language::Japanese => Language::Japanese,
            bip39_crate::Language::Korean => Language::Korean,
            bip39_crate::Language::Portuguese => Language::Portuguese,
            bip39_crate::Language::Spanish => Language::Spanish,
        }
    }
}

impl Language {
    /// Every supported wordlist language, in the deterministic order
    /// any-language parsing and validation try them (English first).
    pub const ALL: [Language; 10] = [
        Language::English,
        Language::ChineseSimplified,
        Language::ChineseTraditional,
        Language::Czech,
        Language::French,
        Language::Italian,
        Language::Japanese,
        Language::Korean,
        Language::Portuguese,
        Language::Spanish,
    ];

    /// Raw BIP-39 wordlist (2048 words) for this language.
    ///
    /// Low-level primitive for callers that need direct wordlist access —
    /// e.g. building membership sets for recover-flow word validation.
    /// Membership against these lists is exact (no normalization).
    /// [`Mnemonic::normalize_phrase`] helps with case folding, whitespace
    /// normalization, and NFC/NFD equivalence, but it does not remove
    /// diacritics — so a caller checking "cafe" against "café" still misses.
    pub fn word_list(&self) -> &'static [&'static str] {
        bip39_word_list((*self).into())
    }
}

/// `language`'s 2048-word list, borrowed from bip39.
///
/// `bip39::Language::word_list` is `#[inline]` and returns a reference to a `const`, and
/// rustc emits a promoted constant once per codegen unit that uses it: each copy of all
/// ten lists is about 0.8 MiB of relocated data the loader writes at startup. Calling
/// `word_list`, `find_word` or `Mnemonic::words` from key-wallet adds a copy (clippy
/// `disallowed-methods` rejects them). `words_by_prefix` is not inlined, so every
/// key-wallet word lookup shares the one copy of bip39's `language` module. That is still
/// not the copy bip39's parser uses, so the phrase and seed paths, which every wallet
/// takes, use none of this: [`Mnemonic::phrase`] writes through bip39's
/// `Display`, which shares the parser's copy.
pub(crate) fn bip39_word_list(language: bip39_crate::Language) -> &'static [&'static str; 2048] {
    #[expect(
        deprecated,
        reason = "the empty prefix matches every word, so the slice is the whole list"
    )]
    language.words_by_prefix("").try_into().expect("a bip39 word list has 2048 words")
}

/// Ideographic space (U+3000), inserted between CJK words by
/// [`Mnemonic::cleanup_phrase`].
const IDEO_SP: &str = "\u{3000}";

/// `phrase` in NFKD form, in a buffer that is wiped when dropped, or `None` when it already
/// is NFKD. The buffer is allocated at its final size, so it never reallocates and leaves
/// no partial copy behind.
fn nfkd_zeroizing(phrase: &str) -> Option<Zeroizing<String>> {
    use unicode_normalization::{is_nfkd_quick, IsNormalized};
    if is_nfkd_quick(phrase.chars()) == IsNormalized::Yes {
        return None;
    }
    Some(collect_zeroizing(phrase.nfkd()))
}

/// `chars` collected into a buffer that is wiped when dropped. The buffer is allocated at its
/// final size, so it never reallocates and leaves no partial copy behind.
fn collect_zeroizing<I>(chars: I) -> Zeroizing<String>
where
    I: Iterator<Item = char> + Clone,
{
    let len = chars.clone().map(char::len_utf8).sum();
    let mut collected = Zeroizing::new(String::with_capacity(len));
    collected.extend(chars);
    collected
}

/// `s` with every `from` replaced by `to`, as [`str::replace`] does, in a buffer that is wiped
/// when dropped and allocated at its final size.
fn replace_zeroizing(s: &str, from: &str, to: &str) -> Zeroizing<String> {
    let count = s.matches(from).count();
    let len = s.len() - count * from.len() + count * to.len();
    let mut replaced = Zeroizing::new(String::with_capacity(len));
    let mut rest = 0;
    for (start, _) in s.match_indices(from) {
        replaced.push_str(&s[rest..start]);
        replaced.push_str(to);
        rest = start + from.len();
    }
    replaced.push_str(&s[rest..]);
    replaced
}

/// `true` if `word` is a member of *any* supported language's wordlist.
/// Exact membership; caller pre-normalizes.
fn word_in_any_list(word: &str) -> bool {
    Language::ALL.iter().any(|l| l.word_list().contains(&word))
}

/// `true` if the (already-normalized) phrase decodes (all words present +
/// valid checksum) in *some* supported language — the boolean face of
/// [`Mnemonic::from_phrase`]. Note this enforces the BIP-39
/// ≥12-word floor; inert here — its only caller is
/// [`Mnemonic::cleanup_phrase`]'s early-return gate.
fn phrase_is_valid_any(normalized: &str) -> bool {
    Mnemonic::from_phrase(normalized).is_ok()
}

/// BIP39 Mnemonic phrase
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Mnemonic {
    inner: bip39_crate::Mnemonic,
}

/// Shows the language and the word count, never the words.
impl fmt::Debug for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mnemonic")
            .field("language", &self.language())
            .field("word_count", &self.word_count())
            .finish()
    }
}

/// The phrase as a string (`String`'s layout), written from a wiped buffer.
#[cfg(feature = "bincode")]
impl bincode::Encode for Mnemonic {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E,
    ) -> core::result::Result<(), bincode::error::EncodeError> {
        self.phrase().as_str().encode(encoder)
    }
}

/// Reads the phrase into a wiped buffer, then parses it with the same deterministic
/// per-language walk as `from_phrase` (bip39's autodetect can fail with
/// `AmbiguousLanguages` on shared words).
#[cfg(feature = "bincode")]
impl<C> bincode::Decode<C> for Mnemonic {
    fn decode<D: bincode::de::Decoder<Context = C>>(
        decoder: &mut D,
    ) -> core::result::Result<Self, bincode::error::DecodeError> {
        // Read like a `String` (bincode decodes it as `Vec<u8>` plus a UTF-8 check),
        // but the decoded bytes are wiped when dropped, also on invalid UTF-8.
        let bytes = <Vec<u8> as bincode::Decode<C>>::decode(decoder)?;
        let phrase = match String::from_utf8(bytes) {
            Ok(phrase) => Zeroizing::new(phrase),
            Err(e) => {
                let inner = e.utf8_error();
                drop(Zeroizing::new(e.into_bytes()));
                return Err(bincode::error::DecodeError::Utf8 {
                    inner,
                });
            }
        };
        Mnemonic::from_phrase(&phrase)
            .map_err(|e| bincode::error::DecodeError::OtherString(e.to_string()))
    }
}

/// Delegates to `Decode`: the phrase never aliases the input buffer.
#[cfg(feature = "bincode")]
impl<'de, C> bincode::BorrowDecode<'de, C> for Mnemonic {
    fn borrow_decode<D: bincode::de::BorrowDecoder<'de, Context = C>>(
        decoder: &mut D,
    ) -> core::result::Result<Self, bincode::error::DecodeError> {
        // `String`'s `BorrowDecode` is its `Decode`, so this reads the same bytes and
        // wipes them the same way.
        bincode::Decode::decode(decoder)
    }
}

impl Mnemonic {
    /// Generate a new mnemonic with the specified word count
    #[cfg(feature = "getrandom")]
    pub fn generate(word_count: usize, language: Language) -> Result<Self> {
        // Validate word count and get entropy size
        let entropy_bytes = match word_count {
            12 => 16, // 128 bits / 8
            15 => 20, // 160 bits / 8
            18 => 24, // 192 bits / 8
            21 => 28, // 224 bits / 8
            24 => 32, // 256 bits / 8
            _ => return Err(Error::InvalidMnemonic("Invalid word count".into())),
        };

        // Generate random entropy
        let mut entropy = Zeroizing::new(vec![0u8; entropy_bytes]);
        getrandom::fill(&mut entropy)
            .map_err(|e| Error::InvalidMnemonic(format!("Failed to generate entropy: {}", e)))?;

        // Create mnemonic from entropy with specified language
        let mnemonic = bip39_crate::Mnemonic::from_entropy_in(language.into(), &entropy)
            .map_err(|e| Error::InvalidMnemonic(e.to_string()))?;

        Ok(Self {
            inner: mnemonic,
        })
    }

    /// Generate a new mnemonic with the specified word count
    #[cfg(not(feature = "getrandom"))]
    pub fn generate(word_count: usize, _language: Language) -> Result<Self> {
        let _entropy_bits = match word_count {
            12 => 128,
            15 => 160,
            18 => 192,
            21 => 224,
            24 => 256,
            _ => return Err(Error::InvalidMnemonic("Invalid word count".into())),
        };

        Err(Error::InvalidMnemonic("Mnemonic generation requires getrandom feature".into()))
    }

    /// Create a mnemonic from a phrase.
    ///
    /// This is THE parse path — the wordlist is auto-detected, so anything
    /// [`Self::validate`] accepts also parses wherever key material is
    /// derived. Languages are tried in [`Language::ALL`] order (English
    /// first); the first language in which the phrase fully parses (all
    /// words present + valid checksum) wins. This deliberately avoids
    /// bip39's autodetecting `Mnemonic::parse`, whose `language_of` fails
    /// with `AmbiguousLanguages` when every word is shared across wordlists.
    /// First-match is deterministic, and because the BIP-39 seed is PBKDF2
    /// over the phrase text itself (not the resolved language), a
    /// hypothetical cross-language full-phrase collision could only affect
    /// [`Self::language`] reporting, never the derived seed. When no
    /// language matches, the English parse error is kept in the message —
    /// it carries the most useful diagnostics (unknown-word index, bad
    /// checksum) for the most common case.
    pub fn from_phrase(phrase: &str) -> Result<Self> {
        // `bip39`'s `parse_in` normalizes to NFKD for every language it is given, into a
        // string that is not wiped. Normalize once here instead, then parse the result.
        let normalized = nfkd_zeroizing(phrase);
        let phrase = normalized.as_deref().map_or(phrase, String::as_str);
        let english_error = match bip39_crate::Mnemonic::parse_in_normalized(
            bip39_crate::Language::English,
            phrase,
        ) {
            Ok(inner) => {
                return Ok(Self {
                    inner,
                })
            }
            Err(error) => error,
        };
        for &language in &Language::ALL[1..] {
            if let Ok(inner) = bip39_crate::Mnemonic::parse_in_normalized(language.into(), phrase) {
                return Ok(Self {
                    inner,
                });
            }
        }
        Err(Error::InvalidMnemonic(format!(
            "phrase does not match any supported BIP-39 wordlist ({})",
            english_error
        )))
    }

    /// Create a mnemonic from a phrase in `language`'s wordlist only.
    ///
    /// Unlike [`Self::from_phrase`], a phrase that several wordlists accept parses in
    /// `language`. The phrase is normalized the same wipe-aware way.
    pub fn from_phrase_in(phrase: &str, language: Language) -> Result<Self> {
        let normalized = nfkd_zeroizing(phrase);
        let phrase = normalized.as_deref().map_or(phrase, String::as_str);
        let inner = bip39_crate::Mnemonic::parse_in_normalized(language.into(), phrase)
            .map_err(|e| Error::InvalidMnemonic(e.to_string()))?;
        Ok(Self {
            inner,
        })
    }

    /// The wordlist language this mnemonic was parsed or generated in.
    pub fn language(&self) -> Language {
        self.inner.language().into()
    }

    /// The phrase (words joined by single spaces), wiped when dropped.
    ///
    /// The buffer is allocated with its exact final capacity up front, so it
    /// never reallocates and leaves no partial copy of the phrase behind.
    ///
    /// Written by bip39's `Display`, which reads the parser's copy of the word lists
    /// (see `bip39_word_list`); a first pass only counts the bytes.
    pub fn phrase(&self) -> Zeroizing<String> {
        struct Len(usize);
        impl fmt::Write for Len {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.0 += s.len();
                Ok(())
            }
        }
        let mut len = Len(0);
        fmt::write(&mut len, format_args!("{}", self.inner)).expect("counting cannot fail");
        let mut phrase = Zeroizing::new(String::with_capacity(len.0));
        fmt::write(&mut *phrase, format_args!("{}", self.inner))
            .expect("writing to a String cannot fail");
        phrase
    }

    /// Get the word count
    pub fn word_count(&self) -> usize {
        self.inner.word_count()
    }

    /// Create a mnemonic from entropy bytes
    pub fn from_entropy(entropy: &[u8], language: Language) -> Result<Self> {
        let mnemonic = bip39_crate::Mnemonic::from_entropy_in(language.into(), entropy)
            .map_err(|e| Error::InvalidMnemonic(e.to_string()))?;

        Ok(Self {
            inner: mnemonic,
        })
    }

    /// The BIP39 seed for `passphrase` (NFKD-normalised), wiped when dropped. The
    /// phrase, the salt and the seed are built in zeroizing buffers.
    pub fn to_seed(&self, passphrase: &str) -> Zeroizing<[u8; 64]> {
        dash_core::bip39_seed(self.phrase().as_bytes(), passphrase)
    }

    /// Derive extended private key from this mnemonic
    pub fn to_extended_key(
        &self,
        passphrase: &str,
        network: crate::Network,
    ) -> Result<ExtendedPrivKey> {
        let seed = self.to_seed(passphrase);
        ExtendedPrivKey::new_master(network, &seed[..]).map_err(Into::into)
    }

    /// Validate a mnemonic phrase against every supported wordlist.
    ///
    /// Defined as "does [`Self::from_phrase`] succeed" so validation and
    /// parsing share one path and can never disagree.
    pub fn validate(phrase: &str) -> bool {
        Self::from_phrase(phrase).is_ok()
    }

    /// Normalize a phrase for lenient validation / wordlist-membership input:
    /// NFKD + lowercase + collapse every whitespace run to a single ASCII
    /// space (ends trimmed). This is **input tolerance** for user-typed
    /// phrases, NOT BIP39 seed normalization — [`Self::to_seed`] performs the
    /// BIP39 (NFKD-only) normalization required for seed derivation.
    ///
    /// The intermediate copies are wiped when dropped, and the returned string is allocated at
    /// its final size. The lowercase copy comes from [`str::to_lowercase`], which can reallocate,
    /// leaving an earlier buffer unwiped, when a lowercase form is longer than its character.
    pub fn normalize_phrase(input: &str) -> String {
        let nfkd = nfkd_zeroizing(input);
        let nfkd = nfkd.as_deref().map_or(input, String::as_str);
        let lower = Zeroizing::new(nfkd.to_lowercase());
        let words: Vec<&str> = lower.split_whitespace().collect();
        let len =
            words.iter().map(|word| word.len()).sum::<usize>() + words.len().saturating_sub(1);
        let mut normalized = String::with_capacity(len);
        for (i, word) in words.iter().enumerate() {
            if i > 0 {
                normalized.push(' ');
            }
            normalized.push_str(word);
        }
        normalized
    }

    /// Minimal cleanup of user-typed recover input for display/editing, plus
    /// CJK ideographic auto-splitting (parity with DashSync's
    /// `cleanupPhrase:`): strips characters outside (letter ∪ combining mark
    /// ∪ whitespace), converts newlines to spaces, collapses double spaces and
    /// trims leading whitespace; then, if the phrase doesn't already validate
    /// in some supported language, splits no-space CJK input by wrapping
    /// wordlist matches in ideographic spaces (U+3000). Returns the cleaned,
    /// pre-[`Self::normalize_phrase`] string.
    ///
    /// Index note: DashSync indexes UTF-16 units (`characterAtIndex:`); we use
    /// Unicode scalars (`char`). Every BIP-39 CJK word is in the BMP (1 char =
    /// 1 UTF-16 unit), so the two indexings agree.
    pub fn cleanup_phrase(phrase: &str) -> String {
        // (0) Bound pathological input: a real BIP-39 phrase is <= 24 words,
        //     well under 1 KiB. Past a generous byte cap, skip the superlinear
        //     CJK scan and return the input verbatim — a long no-space CJK
        //     paste would otherwise drive large allocations on the caller's
        //     (typically UI) thread. The UI enforces the real phrase length.
        const MAX_CLEANUP_BYTES: usize = 4096;
        if phrase.len() > MAX_CLEANUP_BYTES {
            return phrase.to_string();
        }

        // (1) remove chars not in (letter ∪ mark ∪ whitespace). DashSync uses
        //     `letterCharacterSet` (Unicode L* AND M*) ∪ whitespaceAndNewline,
        //     inverted. We mirror M* via `is_combining_mark` so NFKD-decomposed
        //     input keeps its combining marks (e.g. Japanese voiced kana か+゙,
        //     Latin diacritics) instead of being corrupted.
        //
        //     Every intermediate copy below is a `Zeroizing` buffer, wiped when replaced or
        //     dropped, and allocated at its final size so it never reallocates. Only
        //     `normalize_phrase`'s `to_lowercase` can reallocate.
        let s = collect_zeroizing(
            phrase
                .chars()
                .filter(|&c| c.is_alphabetic() || is_combining_mark(c) || c.is_whitespace()),
        );

        // (2) canonicalize every Unicode whitespace to an ASCII space — not
        //     just '\n'. Step (1) keeps all whitespace, and the valid-phrase
        //     early return below returns this string verbatim, so a pasted
        //     CRLF/tab-delimited phrase would otherwise come back with '\r' /
        //     '\t' still in it. (Seed-equivalent: BIP-39 NFKD maps U+3000 and
        //     friends to U+0020 anyway.)
        let mut s = collect_zeroizing(s.chars().map(|c| {
            if c.is_whitespace() {
                ' '
            } else {
                c
            }
        }));

        // (3) collapse "  " -> " "
        while s.contains("  ") {
            s = replace_zeroizing(&s, "  ", " ");
        }

        // (4) trim leading whitespace only (DashSync deletes index-0 ws in a loop)
        let mut s = Zeroizing::new(s.trim_start().to_string());

        // (5) normalize + validity check; if valid, return the cleaned (pre-
        //     normalize) string verbatim — DashSync `return s;`
        let normalized = Zeroizing::new(Self::normalize_phrase(&s));
        if phrase_is_valid_any(&normalized) {
            return core::mem::take(&mut *s);
        }

        // (6) CJK auto-split: walk the words of the *normalized* phrase; for
        //     each word starting at/after U+3000 that isn't already a whole
        //     valid word, scan substrings (len ≤ 8) and wrap valid matches in
        //     `s` with U+3000.
        //
        //     `s` still holds the caller's original Unicode form (e.g. NFC,
        //     which iOS Japanese IMEs emit), but the candidates below are
        //     sliced from `normalized` (NFKD). `String::replace` is exact-byte,
        //     so an NFKD candidate never matches an NFC `s` and nothing would
        //     be wrapped — the no-space phrase would come back unsplit. NFKD
        //     `s` here so the replace can hit. NFKD is the BIP-39 canonical
        //     form (the wordlist + `to_seed` use it), so emitting it from the
        //     split path is correct. (DSBIP39Mnemonic has the same
        //     original-vs-NFKD mismatch; this fixes it.)
        s = collect_zeroizing(s.nfkd());

        let dbl_ideo = format!("{IDEO_SP}{IDEO_SP}");
        for word in normalized.split(' ') {
            let mut wchars = Zeroizing::new(Vec::with_capacity(word.chars().count()));
            wchars.extend(word.chars());
            if wchars.is_empty() {
                continue;
            }
            if (wchars[0] as u32) < 0x3000 || word_in_any_list(word) {
                continue;
            }

            let wlen = wchars.len();
            let mut i = 0usize;
            while i < wlen {
                let mut j = core::cmp::min(8, wlen - i);
                while j >= 1 {
                    let candidate = collect_zeroizing(wchars[i..i + j].iter().copied());
                    if word_in_any_list(&candidate) {
                        let wrapped = collect_zeroizing(
                            IDEO_SP.chars().chain(candidate.chars()).chain(IDEO_SP.chars()),
                        );
                        s = replace_zeroizing(&s, &candidate, &wrapped);
                        while s.contains(&dbl_ideo) {
                            s = replace_zeroizing(&s, &dbl_ideo, IDEO_SP);
                        }
                        // CFStringTrimWhitespace strips leading/trailing ws,
                        // incl. U+3000 (which `str::trim` also treats as ws).
                        s = Zeroizing::new(s.trim().to_string());
                        i += j - 1; // outer `i += 1` advances past the match
                        break;
                    }
                    j -= 1;
                }
                i += 1;
            }
        }

        core::mem::take(&mut *s)
    }
}

impl FromStr for Mnemonic {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_phrase(s)
    }
}

impl fmt::Display for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.phrase())
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use hex_conservative::{decode_to_vec, DisplayHex};

    #[test]
    #[cfg(feature = "getrandom")]
    fn test_mnemonic_generation() {
        let mnemonic = Mnemonic::generate(12, Language::English).unwrap();
        assert_eq!(mnemonic.word_count(), 12);
    }

    /// Regression guard against zero-padded and stuck-bit entropy: a buffer
    /// that is the right BIP-39 width but only partly filled, with the
    /// remainder constant across draws.
    ///
    /// Checked per supported word count: the recovered entropy is the full
    /// BIP-39 width, it round-trips back to the same phrase, no two samples
    /// collide, and every bit position takes both values across samples.
    ///
    /// This says nothing about how much real entropy those bits carry, and
    /// must not be read as verifying that it is full-width. A generator that
    /// expands a 32- or 48-bit seed through a hash or PRNG — the actual defect
    /// in Milk Sad (CVE-2023-39910) and Trust Wallet (CVE-2023-31290) —
    /// produces freely varying bits and passes every assertion below. No
    /// statistical test at this sample size would separate it from a real
    /// CSPRNG. That property is instead held by construction, and only review
    /// can protect it: [`Mnemonic::generate`] must fill its entropy buffer
    /// directly from `getrandom` (the OS CSPRNG) and must never route through
    /// a seeded RNG.
    #[test]
    #[cfg(feature = "getrandom")]
    fn generate_entropy_has_expected_width_and_no_stuck_bits() {
        // 64 samples already makes a stuck bit a 2^-63 event; 128 is margin.
        const SAMPLES: usize = 128;

        for (word_count, entropy_bytes) in [(12, 16), (15, 20), (18, 24), (21, 28), (24, 32)] {
            let bits = entropy_bytes * 8;
            let mut seen = std::collections::HashSet::new();
            let mut ones = vec![0usize; bits];

            for _ in 0..SAMPLES {
                let mnemonic = Mnemonic::generate(word_count, Language::English).unwrap();
                assert_eq!(mnemonic.word_count(), word_count);

                let entropy = mnemonic.inner.to_entropy();
                assert_eq!(
                    entropy.len(),
                    entropy_bytes,
                    "{word_count}-word phrase must carry {entropy_bytes} entropy bytes"
                );

                // The phrase encodes exactly this entropy — nothing was
                // dropped or padded on the way in.
                assert_eq!(
                    Mnemonic::from_entropy(&entropy, Language::English).unwrap().phrase(),
                    mnemonic.phrase(),
                    "{word_count}-word entropy must round-trip to the same phrase"
                );

                for (i, byte) in entropy.iter().enumerate() {
                    for k in 0..8 {
                        if byte >> (7 - k) & 1 == 1 {
                            ones[i * 8 + k] += 1;
                        }
                    }
                }
                assert!(seen.insert(entropy), "{word_count}-word entropy repeated across draws");
            }

            for (bit, &count) in ones.iter().enumerate() {
                assert!(
                    count > 0 && count < SAMPLES,
                    "{word_count}-word entropy bit {bit} never varied across {SAMPLES} draws \
                     ({count} ones) — the buffer is zero-padded, or the source carries \
                     fewer than {bits} bits"
                );
            }
        }
    }

    #[test]
    fn test_mnemonic_validation() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(Mnemonic::validate(phrase));

        // Test invalid checksum (from DashSync tests)
        let invalid_phrase =
            "bless cloud wheel regular tiny venue bird web grief security dignity zoo";
        assert!(!Mnemonic::validate(invalid_phrase));
    }

    // The complete English BIP-39 vector set, passphrase "TREZOR", as the bip39 3.0.0 crate
    // (CC0-1.0) carries them: entropy, phrase, seed.
    const TREZOR_VECTORS: &[(&str, &str, &str)] = &[
        (
            "00000000000000000000000000000000",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        ),
        (
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
        ),
        (
            "80808080808080808080808080808080",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
            "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8",
        ),
        (
            "ffffffffffffffffffffffffffffffff",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069",
        ),
        (
            "000000000000000000000000000000000000000000000000",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent",
            "035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa",
        ),
        (
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will",
            "f2b94508732bcbacbcc020faefecfc89feafa6649a5491b8c952cede496c214a0c7b3c392d168748f2d4a612bada0753b52a1c7ac53c1e93abd5c6320b9e95dd",
        ),
        (
            "808080808080808080808080808080808080808080808080",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always",
            "107d7c02a5aa6f38c58083ff74f04c607c2d2c0ecc55501dadd72d025b751bc27fe913ffb796f841c49b1d33b610cf0e91d3aa239027f5e99fe4ce9e5088cd65",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffff",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when",
            "0cd6e5d827bb62eb8fc1e262254223817fd068a74b5b449cc2f667c3f1f985a76379b43348d952e2265b4cd129090758b3e3c2c49103b5051aac2eaeb890a528",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
            "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8",
        ),
        (
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
            "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87",
        ),
        (
            "8080808080808080808080808080808080808080808080808080808080808080",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
            "c0c519bd0e91a2ed54357d9d1ebef6f5af218a153624cf4f2da911a0ed8f7a09e2ef61af0aca007096df430022f7a2b6fb91661a9589097069720d015e4e982f",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
            "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad",
        ),
        (
            "9e885d952ad362caeb4efe34a8e91bd2",
            "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
            "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028",
        ),
        (
            "6610b25967cdcca9d59875f5cb50b0ea75433311869e930b",
            "gravity machine north sort system female filter attitude volume fold club stay feature office ecology stable narrow fog",
            "628c3827a8823298ee685db84f55caa34b5cc195a778e52d45f59bcf75aba68e4d7590e101dc414bc1bbd5737666fbbef35d1f1903953b66624f910feef245ac",
        ),
        (
            "68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
            "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
            "64c87cde7e12ecf6704ab95bb1408bef047c22db4cc7491c4271d170a1b213d20b385bc1588d9c7b38f1b39d415665b8a9030c9ec653d75e65f847d8fc1fc440",
        ),
        (
            "c0ba5a8e914111210f2bd131f3d5e08d",
            "scheme spot photo card baby mountain device kick cradle pact join borrow",
            "ea725895aaae8d4c1cf682c1bfd2d358d52ed9f0f0591131b559e2724bb234fca05aa9c02c57407e04ee9dc3b454aa63fbff483a8b11de949624b9f1831a9612",
        ),
        (
            "6d9be1ee6ebd27a258115aad99b7317b9c8d28b6d76431c3",
            "horn tenant knee talent sponsor spell gate clip pulse soap slush warm silver nephew swap uncle crack brave",
            "fd579828af3da1d32544ce4db5c73d53fc8acc4ddb1e3b251a31179cdb71e853c56d2fcb11aed39898ce6c34b10b5382772db8796e52837b54468aeb312cfc3d",
        ),
        (
            "9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863",
            "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside",
            "72be8e052fc4919d2adf28d5306b5474b0069df35b02303de8c1729c9538dbb6fc2d731d5f832193cd9fb6aeecbc469594a70e3dd50811b5067f3b88b28c3e8d",
        ),
        (
            "23db8160a31d3e0dca3688ed941adbf3",
            "cat swing flag economy stadium alone churn speed unique patch report train",
            "deb5f45449e615feff5640f2e49f933ff51895de3b4381832b3139941c57b59205a42480c52175b6efcffaa58a2503887c1e8b363a707256bdd2b587b46541f5",
        ),
        (
            "8197a4a47f0425faeaa69deebc05ca29c0a5b5cc76ceacc0",
            "light rule cinnamon wrap drastic word pride squirrel upgrade then income fatal apart sustain crack supply proud access",
            "4cbdff1ca2db800fd61cae72a57475fdc6bab03e441fd63f96dabd1f183ef5b782925f00105f318309a7e9c3ea6967c7801e46c8a58082674c860a37b93eda02",
        ),
        (
            "066dca1a2bb7e8a1db2832148ce9933eea0f3ac9548d793112d9a95c9407efad",
            "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform",
            "26e975ec644423f4a4c4f4215ef09b4bd7ef924e85d1d17c4cf3f136c2863cf6df0a475045652c57eb5fb41513ca2a2d67722b77e954b4b3fc11f7590449191d",
        ),
        (
            "f30f8c1da665478f49b001d94c5fc452",
            "vessel ladder alter error federal sibling chat ability sun glass valve picture",
            "2aaa9242daafcee6aa9d7269f17d4efe271e1b9a529178d7dc139cd18747090bf9d60295d0ce74309a78852a9caadf0af48aae1c6253839624076224374bc63f",
        ),
        (
            "c10ec20dc3cd9f652c7fac2f1230f7a3c828389a14392f05",
            "scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump",
            "7b4a10be9d98e6cba265566db7f136718e1398c71cb581e1b2f464cac1ceedf4f3e274dc270003c670ad8d02c4558b2f8e39edea2775c9e232c7cb798b069e88",
        ),
        (
            "f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
            "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
            "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998",
        ),
    ];

    #[test]
    fn test_bip39_test_vectors() {
        for &(entropy, phrase, seed) in TREZOR_VECTORS {
            let entropy = decode_to_vec(entropy).unwrap();
            let mnemonic = Mnemonic::from_entropy(&entropy, Language::English).unwrap();
            assert_eq!(mnemonic.phrase().as_str(), phrase);
            assert_eq!(mnemonic.word_count(), phrase.split(' ').count());
            assert_eq!(mnemonic.to_seed("TREZOR").to_lower_hex_string(), seed, "{phrase}");
        }
    }

    // ✓ Test random entropy examples (from DashSync)
    #[test]
    fn test_random_entropy_examples() {
        // Test random entropy 1
        let entropy = hex_conservative::decode_to_vec("77c2b00716cec7213839159e404db50d").unwrap();
        let mnemonic = Mnemonic::from_entropy(&entropy, Language::English).unwrap();
        let expected_phrase =
            "jelly better achieve collect unaware mountain thought cargo oxygen act hood bridge";
        assert_eq!(mnemonic.phrase().as_str(), expected_phrase);

        let seed = mnemonic.to_seed("TREZOR");
        let expected_seed = "b5b6d0127db1a9d2226af0c3346031d77af31e918dba64287a1b44b8ebf63cdd52676f672a290aae502472cf2d602c051f3e6f18055e84e4c43897fc4e51a6ff";
        assert_eq!(seed.to_lower_hex_string(), expected_seed);

        // Test random entropy 2
        let entropy =
            hex_conservative::decode_to_vec("b63a9c59a6e641f288ebc103017f1da9f8290b3da6bdef7b")
                .unwrap();
        let mnemonic = Mnemonic::from_entropy(&entropy, Language::English).unwrap();
        let expected_phrase = "renew stay biology evidence goat welcome casual join adapt armor shuffle fault little machine walk stumble urge swap";
        assert_eq!(mnemonic.phrase().as_str(), expected_phrase);

        let seed = mnemonic.to_seed("TREZOR");
        let expected_seed = "9248d83e06f4cd98debf5b6f010542760df925ce46cf38a1bdb4e4de7d21f5c39366941c69e1bdbf2966e0f6e6dbece898a0e2f0a4c2b3e640953dfe8b7bbdc5";
        assert_eq!(seed.to_lower_hex_string(), expected_seed);
    }

    // ✓ Test Unicode normalization (from DashSync - Czech test case)
    #[test]
    fn test_unicode_normalization() {
        // Test Czech Unicode normalization - all these should produce the same seed
        let words_nfkd =
            "Příšerně žluťoučký kůň úpěl ďábelské ódy zákeřný učeň běžící podél zóny úlů";
        let words_nfc =
            "Příšerně žluťoučký kůň úpěl ďábelské ódy zákeřný učeň běžící podél zóny úlů";

        let _passphrase_nfkd = "Neuvěřitelně bezpečné hesílčko";
        let _passphrase_nfc = "Neuvěřitelně bezpečné hesílčko";

        // Note: In a real implementation we'd need to handle Czech language,
        // but for now we can test that the Unicode normalization works in principle
        // by testing that the same normalized string produces the same results
        let mnemonic1 = Mnemonic::from_phrase(words_nfc);
        let mnemonic2 = Mnemonic::from_phrase(words_nfkd);

        // Both should fail to parse as English, but they should fail consistently
        assert_eq!(mnemonic1.is_ok(), mnemonic2.is_ok());
    }

    // ✓ Test multiple languages (basic test that languages are supported)
    #[test]
    fn test_validate_real_phrase_each_language() {
        // A real 12-word phrase in each bundled language validates in that
        // language. Closes the gap where validate() was exercised only for
        // English (test_mnemonic_validation) and Portuguese
        // (test_portuguese_mnemonic); the other languages were only built via
        // from_entropy in test_multiple_languages, never validate()'d.
        let entropy = hex_conservative::decode_to_vec("00000000000000000000000000000000").unwrap();
        for language in [
            Language::French,
            Language::Spanish,
            Language::Italian,
            Language::Japanese,
            Language::Korean,
            Language::Czech,
            Language::ChineseSimplified,
            Language::ChineseTraditional,
        ] {
            let phrase = Mnemonic::from_entropy(&entropy, language).unwrap().phrase();
            assert!(Mnemonic::validate(&phrase), "{language:?} phrase should validate");
        }

        // Auto-detection resolves the phrase to its own wordlist.
        let french = Mnemonic::from_entropy(&entropy, Language::French).unwrap().phrase();
        assert_eq!(Mnemonic::from_phrase(&french).unwrap().language(), Language::French);
    }

    #[test]
    fn test_multiple_languages() {
        // English
        let phrase_en = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic_en = Mnemonic::from_phrase(phrase_en).unwrap();
        assert_eq!(mnemonic_en.word_count(), 12);

        // Test that we can create mnemonics in different languages
        // (We can't easily test actual phrases without the word lists, but we can test the API)
        let entropy = hex_conservative::decode_to_vec("00000000000000000000000000000000").unwrap();

        let _mnemonic_fr = Mnemonic::from_entropy(&entropy, Language::French).unwrap();
        let _mnemonic_es = Mnemonic::from_entropy(&entropy, Language::Spanish).unwrap();
        let _mnemonic_it = Mnemonic::from_entropy(&entropy, Language::Italian).unwrap();
        let _mnemonic_ja = Mnemonic::from_entropy(&entropy, Language::Japanese).unwrap();
        let _mnemonic_ko = Mnemonic::from_entropy(&entropy, Language::Korean).unwrap();
        let _mnemonic_cs = Mnemonic::from_entropy(&entropy, Language::Czech).unwrap();
        let _mnemonic_pt = Mnemonic::from_entropy(&entropy, Language::Portuguese).unwrap();
        let _mnemonic_zh_cn =
            Mnemonic::from_entropy(&entropy, Language::ChineseSimplified).unwrap();
        let _mnemonic_zh_tw =
            Mnemonic::from_entropy(&entropy, Language::ChineseTraditional).unwrap();
    }

    // ✓ Test Portuguese language support specifically
    #[test]
    fn test_portuguese_mnemonic() {
        // Test with known entropy
        let entropy = hex_conservative::decode_to_vec("00000000000000000000000000000000").unwrap();
        let mnemonic_pt = Mnemonic::from_entropy(&entropy, Language::Portuguese).unwrap();

        // Portuguese phrase for all zeros entropy
        // Note: bip39 library uses "abater" as the 12th word for Portuguese
        let expected_phrase_pt = "abacate abacate abacate abacate abacate abacate abacate abacate abacate abacate abacate abater";
        assert_eq!(mnemonic_pt.phrase().as_str(), expected_phrase_pt);

        // Test seed generation with Portuguese mnemonic
        let seed = mnemonic_pt.to_seed("TREZOR");
        // Portuguese mnemonic with same entropy produces a different seed than English
        let expected_seed = "ab9742b024a1e8bd241b76f8b3a157e9d442da60277bc8f36b8b23afe163de79414fb49fd1a8dd26f4ea7f0dc965c760b3b80727557bdca61e1f0b0f069952f2";
        assert_eq!(seed.to_lower_hex_string(), expected_seed);

        // Test parsing a Portuguese mnemonic phrase
        let phrase_pt = "abacate abacate abacate abacate abacate abacate abacate abacate abacate abacate abacate abater";
        let parsed_mnemonic = Mnemonic::from_phrase(phrase_pt).unwrap();
        assert_eq!(parsed_mnemonic.word_count(), 12);

        // Test validation
        assert!(Mnemonic::validate(phrase_pt));
        assert!(!Mnemonic::validate("palavra invalida teste"));
    }

    // ✓ Test edge cases and error conditions
    #[test]
    fn test_mnemonic_edge_cases() {
        // Test invalid word count
        #[cfg(feature = "getrandom")]
        {
            assert!(Mnemonic::generate(11, Language::English).is_err());
            assert!(Mnemonic::generate(13, Language::English).is_err());
            assert!(Mnemonic::generate(25, Language::English).is_err());
        }

        // Test invalid entropy length
        let invalid_entropy = vec![0u8; 15]; // 15 bytes is not valid
        assert!(Mnemonic::from_entropy(&invalid_entropy, Language::English).is_err());

        // Test empty phrase
        assert!(Mnemonic::from_phrase("").is_err());

        // Test phrase with invalid word
        assert!(Mnemonic::from_phrase("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon invalidword").is_err());

        // Test phrase with wrong word count
        assert!(Mnemonic::from_phrase("abandon abandon abandon").is_err());
    }

    // ✓ Test from_str implementation
    #[test]
    fn test_from_str() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic: Mnemonic = phrase.parse().unwrap();
        assert_eq!(mnemonic.phrase().as_str(), phrase);
    }

    // ✓ Test display implementation
    #[test]
    fn test_display() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = Mnemonic::from_phrase(phrase).unwrap();
        assert_eq!(format!("{}", mnemonic), phrase);
    }

    // Test helper: generate a mnemonic using a provided RNG
    fn generate_using_rng<R: rand::RngCore>(
        word_count: usize,
        language: Language,
        rng: &mut R,
    ) -> Result<Mnemonic> {
        let entropy_bytes = match word_count {
            12 => 16,
            15 => 20,
            18 => 24,
            21 => 28,
            24 => 32,
            _ => return Err(Error::InvalidMnemonic("Invalid word count".into())),
        };

        let mut entropy = vec![0u8; entropy_bytes];
        rng.fill_bytes(&mut entropy);
        Mnemonic::from_entropy(&entropy, language)
    }

    // Test helper: generate a deterministic mnemonic from a u64 seed
    fn generate_with_seed(word_count: usize, language: Language, seed: u64) -> Result<Mnemonic> {
        use rand::SeedableRng;

        let mut seed_bytes = [0u8; 32];
        seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
        let mut rng = rand::rngs::StdRng::from_seed(seed_bytes);
        generate_using_rng(word_count, language, &mut rng)
    }

    #[test]
    fn test_generate_using_rng() {
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        // Create a seeded RNG for deterministic results
        let mut rng = StdRng::seed_from_u64(12345);

        // Generate 12-word mnemonic
        let mnemonic = generate_using_rng(12, Language::English, &mut rng).unwrap();
        assert_eq!(mnemonic.word_count(), 12);

        // Generate 24-word mnemonic
        let mut rng = StdRng::seed_from_u64(12345);
        let mnemonic24 = generate_using_rng(24, Language::English, &mut rng).unwrap();
        assert_eq!(mnemonic24.word_count(), 24);

        // Test with different language
        let mut rng = StdRng::seed_from_u64(54321);
        let mnemonic_jp = generate_using_rng(12, Language::Japanese, &mut rng).unwrap();
        assert_eq!(mnemonic_jp.word_count(), 12);

        // Test invalid word count
        let mut rng = StdRng::seed_from_u64(99999);
        assert!(generate_using_rng(13, Language::English, &mut rng).is_err());
    }

    // Test deterministic mnemonic generation from seed
    #[test]
    fn test_generate_with_seed() {
        // Generate mnemonic from seed
        let seed = 42u64;
        let mnemonic1 = generate_with_seed(12, Language::English, seed).unwrap();
        let mnemonic2 = generate_with_seed(12, Language::English, seed).unwrap();

        // Same seed should produce same mnemonic
        assert_eq!(mnemonic1.phrase(), mnemonic2.phrase());
        assert_eq!(mnemonic1.word_count(), 12);

        // Different seed should produce different mnemonic
        let mnemonic3 = generate_with_seed(12, Language::English, 43).unwrap();
        assert_ne!(mnemonic1.phrase(), mnemonic3.phrase());

        // Test with different word counts
        let mnemonic_15 = generate_with_seed(15, Language::English, seed).unwrap();
        assert_eq!(mnemonic_15.word_count(), 15);

        let mnemonic_18 = generate_with_seed(18, Language::English, seed).unwrap();
        assert_eq!(mnemonic_18.word_count(), 18);

        let mnemonic_21 = generate_with_seed(21, Language::English, seed).unwrap();
        assert_eq!(mnemonic_21.word_count(), 21);

        let mnemonic_24 = generate_with_seed(24, Language::English, seed).unwrap();
        assert_eq!(mnemonic_24.word_count(), 24);

        // Test with different languages
        let mnemonic_fr = generate_with_seed(12, Language::French, seed).unwrap();
        assert_eq!(mnemonic_fr.word_count(), 12);
        // French mnemonic should be different from English even with same seed and entropy
        // (due to different word lists)

        // Test invalid word count
        assert!(generate_with_seed(10, Language::English, seed).is_err());
        assert!(generate_with_seed(25, Language::English, seed).is_err());
    }

    // Test that generate_with_seed is truly deterministic
    #[test]
    fn test_generate_with_seed_deterministic() {
        let test_seeds = vec![0u64, 1, 100, 1000, u64::MAX];

        for seed in test_seeds {
            // Generate multiple times with same seed
            let mnemonics: Vec<_> =
                (0..5).map(|_| generate_with_seed(12, Language::English, seed).unwrap()).collect();

            // All should be identical
            let first_phrase = mnemonics[0].phrase();
            for mnemonic in &mnemonics[1..] {
                assert_eq!(
                    mnemonic.phrase(),
                    first_phrase,
                    "Mnemonic generation with seed {} was not deterministic",
                    seed
                );
            }
        }
    }

    #[test]
    fn test_normalize_phrase() {
        assert_eq!(
            Mnemonic::normalize_phrase("  ABANDON\tabout \n legal  "),
            "abandon about legal"
        );
        assert_eq!(Mnemonic::normalize_phrase(""), "");
        assert_eq!(Mnemonic::normalize_phrase("   "), "");
        // Idempotent.
        let once = Mnemonic::normalize_phrase("  ABANDON\tAbout ");
        assert_eq!(Mnemonic::normalize_phrase(&once), once);
    }

    #[test]
    fn test_normalize_phrase_allocates_its_final_size() {
        // U+023A's lowercase form is longer than it is.
        for input in
            ["  ABANDON\tabout \n legal  ", "", "   ", "\u{00c1}baco  \u{00e1}baco", "\u{023a}bc"]
        {
            let normalized = Mnemonic::normalize_phrase(input);
            assert_eq!(normalized.capacity(), normalized.len(), "{:?}", input);
        }
    }

    #[test]
    fn test_collect_zeroizing_allocates_its_final_size() {
        let text = "abandon\u{3000}\u{304d}\u{3087}\u{3046}";
        let collected = collect_zeroizing(text.chars());
        assert_eq!(collected.as_str(), text);
        assert_eq!(collected.capacity(), collected.len());
    }

    #[test]
    fn test_replace_zeroizing_matches_str_replace_at_its_final_size() {
        let cases = [
            ("a  b   c    d", "  ", " "),
            ("", "  ", " "),
            ("abc", "x", "yy"),
            ("ab", "", "x"),
            ("aaaa", "aa", "a"),
            ("\u{304d}\u{3087}\u{3046}", "\u{3087}", "\u{3000}\u{3087}\u{3000}"),
            ("\u{3000}\u{3000}x\u{3000}\u{3000}", "\u{3000}\u{3000}", "\u{3000}"),
        ];
        for (text, from, to) in cases {
            let replaced = replace_zeroizing(text, from, to);
            assert_eq!(replaced.as_str(), text.replace(from, to), "{:?}", (text, from, to));
            assert_eq!(replaced.capacity(), replaced.len(), "{:?}", (text, from, to));
        }
    }

    #[test]
    fn test_normalize_phrase_unicode_forms_converge() {
        use unicode_normalization::UnicodeNormalization;
        // NFC and NFD of the same accented text both normalize (NFKD) identically.
        let nfc = "café au lait";
        let nfd: String = nfc.nfd().collect();
        assert_ne!(nfc, nfd.as_str());
        assert_eq!(Mnemonic::normalize_phrase(nfc), Mnemonic::normalize_phrase(&nfd));
    }

    // --- word_list + cleanup_phrase (recover-flow primitives) ---

    /// First word of a language's all-zero-entropy 12-word phrase — a real
    /// wordlist entry for that language.
    fn first_word(lang: Language) -> String {
        Mnemonic::from_entropy(&[0u8; 16], lang)
            .unwrap()
            .phrase()
            .split(' ')
            .next()
            .unwrap()
            .to_string()
    }

    fn word_in_english(w: &str) -> bool {
        Language::English.word_list().contains(&w)
    }

    #[test]
    fn phrase_is_the_words_in_an_exact_buffer() {
        for lang in Language::ALL {
            let list = lang.word_list();
            for len in [16, 32] {
                let mnemonic = Mnemonic::from_entropy(&[0x5a; 32][..len], lang).unwrap();
                let words: Vec<&str> = mnemonic.inner.word_indices().map(|i| list[i]).collect();
                let phrase = mnemonic.phrase();
                assert_eq!(phrase.as_str(), words.join(" "), "{lang:?}");
                assert_eq!(phrase.capacity(), phrase.len(), "{lang:?}: the buffer grew");
            }
        }
    }

    #[test]
    fn word_list_has_expected_shape() {
        // Every supported language exposes the full 2048-word BIP-39 list.
        for lang in Language::ALL {
            assert_eq!(lang.word_list().len(), 2048, "{lang:?} wordlist must be 2048 words");
        }
        // Known English endpoints (BIP-39 English is the canonical reference).
        let en = Language::English.word_list();
        assert_eq!(en[0], "abandon");
        assert_eq!(en[2047], "zoo");
        // Cross-script disjointness: a Japanese entry isn't an English word.
        let jp0 = Language::Japanese.word_list()[0];
        assert!(!en.contains(&jp0));
    }

    #[test]
    fn every_language_word_validates_in_union() {
        // A representative word from each supported language is a member of the
        // all-language union; only English words are English-local.
        for lang in Language::ALL {
            let w = first_word(lang);
            assert!(word_in_any_list(&w), "{lang:?} word should be in the union");
        }
        assert!(word_in_english(&first_word(Language::English)));
        assert!(!word_in_english(&first_word(Language::Japanese)));
        assert!(!word_in_english(&first_word(Language::ChineseSimplified)));
    }

    #[test]
    fn cleanup_strips_punctuation_and_passes_valid_through() {
        let dirty = "abandon, abandon. abandon abandon abandon abandon abandon abandon abandon abandon abandon about!";
        let cleaned = Mnemonic::cleanup_phrase(dirty);
        assert!(!cleaned.contains(','));
        assert!(!cleaned.contains('.'));
        assert!(!cleaned.contains('!'));
        // valid branch returns a string that normalizes to the valid phrase
        assert!(phrase_is_valid_any(&Mnemonic::normalize_phrase(&cleaned)));
    }

    #[test]
    fn cleanup_canonicalizes_crlf_and_tabs() {
        // A valid English phrase pasted with CRLF / tab separators must come
        // back as a single-space phrase — control whitespace must not survive
        // into the returned string via the valid-phrase early return.
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let words: Vec<&str> = phrase.split(' ').collect();
        for dirty in [words.join("\r\n"), words.join("\t"), words.join(" \t ")] {
            let cleaned = Mnemonic::cleanup_phrase(&dirty);
            assert!(!cleaned.contains('\r'), "no CR survives: {cleaned:?}");
            assert!(!cleaned.contains('\t'), "no tab survives: {cleaned:?}");
            assert!(!cleaned.contains('\n'), "no LF survives: {cleaned:?}");
            assert_eq!(cleaned, phrase, "canonicalizes to the single-space phrase");
        }
    }

    #[test]
    fn cjk_passthrough_and_autosplit() {
        // Distinct-word valid Japanese phrase (varied entropy avoids the
        // repeated-word ambiguity that defeats any greedy re-splitter).
        let entropy = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a,
            0x69, 0x78,
        ];
        let spaced = Mnemonic::from_entropy(&entropy, Language::Japanese).unwrap().phrase();
        assert!(
            phrase_is_valid_any(&Mnemonic::normalize_phrase(&spaced)),
            "fixture must be a valid Japanese phrase"
        );

        // (a) a space-separated valid CJK phrase passes the valid branch through
        assert!(phrase_is_valid_any(&Mnemonic::normalize_phrase(&Mnemonic::cleanup_phrase(
            &spaced
        ))));

        // (b) a no-space CJK phrase gets ideographic spaces inserted
        let nospace: String = spaced.split(' ').collect();
        assert!(
            Mnemonic::cleanup_phrase(&nospace).contains(IDEO_SP),
            "cleanup should insert ideographic spaces into a no-space CJK phrase"
        );
    }

    #[test]
    fn nfc_japanese_no_space_autosplit() {
        // Regression guard for the NFC/NFKD mismatch in cleanup_phrase: iOS
        // Japanese IMEs emit precomposed (NFC) text, the BIP-39 wordlist is
        // NFKD. A no-space NFC Japanese phrase must still auto-split — the CJK
        // loop NFKDs the working buffer so the exact-byte replace can hit.
        use unicode_normalization::UnicodeNormalization;
        let entropy = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a,
            0x69, 0x78,
        ];
        let phrase = Mnemonic::from_entropy(&entropy, Language::Japanese).unwrap().phrase();
        let nfkd_nospace: String = phrase.split(' ').collect();
        let nfc_nospace: String = nfkd_nospace.nfc().collect();
        // The fixture must actually be NFC (different bytes) to exercise the bug.
        assert_ne!(
            nfc_nospace, nfkd_nospace,
            "fixture must be NFC (distinct from NFKD) to cover the bug"
        );

        let from_nfc = Mnemonic::cleanup_phrase(&nfc_nospace);
        let from_nfkd = Mnemonic::cleanup_phrase(&nfkd_nospace);
        assert!(
            from_nfc.contains(IDEO_SP),
            "NFC no-space Japanese phrase should still get ideographic spaces"
        );
        // NFC input must auto-split *identically* to the equivalent NFKD input;
        // `.contains(IDEO_SP)` alone is too weak (unvoiced words split anyway).
        assert_eq!(from_nfc, from_nfkd, "NFC input must auto-split the same as NFKD input");
    }

    #[test]
    fn chinese_no_space_autosplit() {
        // Simplified-Chinese words are single ideographs; a no-space phrase
        // must get ideographic spaces inserted by cleanup.
        let entropy = [
            0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e,
            0x8f, 0x90,
        ];
        let nospace: String = Mnemonic::from_entropy(&entropy, Language::ChineseSimplified)
            .unwrap()
            .phrase()
            .split(' ')
            .collect();
        assert!(
            Mnemonic::cleanup_phrase(&nospace).contains(IDEO_SP),
            "no-space Chinese phrase should get ideographic spaces"
        );
    }

    /// Exact outputs, pinned to what `cleanup_phrase` returned before its intermediate copies
    /// were made wiping.
    #[test]
    fn cleanup_phrase_exact_outputs() {
        // Not a valid phrase: punctuation is dropped, whitespace collapsed, and only the start
        // trimmed.
        assert_eq!(Mnemonic::cleanup_phrase("  foo,,  bar\t\tbaz "), "foo bar baz ");
        // Not a valid phrase: the result comes back in NFKD form.
        assert_eq!(Mnemonic::cleanup_phrase("\u{e9}t\u{e9} x"), "e\u{301}te\u{301} x");
        // Simplified-Chinese words are single ideographs, so a no-space phrase comes back with
        // an ideographic space between every two words.
        let entropy = [
            0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e,
            0x8f, 0x90,
        ];
        let phrase =
            Mnemonic::from_entropy(&entropy, Language::ChineseSimplified).unwrap().phrase();
        let nospace: String = phrase.split(' ').collect();
        let expected = phrase.split(' ').collect::<Vec<_>>().join(IDEO_SP);
        assert_eq!(Mnemonic::cleanup_phrase(&nospace), expected);
    }

    #[test]
    fn cleanup_strips_punctuation_around_cjk() {
        // Punctuation removal and CJK auto-split must both fire on a no-space
        // CJK phrase that arrives with ASCII punctuation interleaved.
        let entropy = [
            0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e,
            0x8f, 0x90,
        ];
        let phrase =
            Mnemonic::from_entropy(&entropy, Language::ChineseSimplified).unwrap().phrase();
        let dirty = phrase.split(' ').collect::<Vec<_>>().join(",");
        let cleaned = Mnemonic::cleanup_phrase(&dirty);
        assert!(!cleaned.contains(','), "punctuation must be stripped: {cleaned:?}");
        assert!(
            cleaned.contains(IDEO_SP),
            "CJK split should insert ideographic spaces: {cleaned:?}"
        );
    }

    #[test]
    fn cleanup_wraps_all_occurrences_of_repeated_cjk_word() {
        // The CJK split uses a global String::replace, so every occurrence of a
        // repeated word is wrapped; the loop must terminate without panic.
        let cw = first_word(Language::ChineseSimplified); // a single valid ideograph
        let nospace = format!("{cw}{cw}{cw}");
        let cleaned = Mnemonic::cleanup_phrase(&nospace);
        assert!(
            cleaned.contains(IDEO_SP),
            "repeated CJK word should get ideographic spaces: {cleaned:?}"
        );
        assert_eq!(
            cleaned.matches(cw.as_str()).count(),
            3,
            "all occurrences preserved (wrap-all, no loss/dup): {cleaned:?}"
        );
    }

    #[test]
    fn cleanup_phrase_caps_pathological_input() {
        // Past the byte cap, input is returned verbatim instead of driving the
        // superlinear CJK scan.
        let huge = "あ".repeat(5000); // ~15 KB, well over MAX_CLEANUP_BYTES
        assert_eq!(
            Mnemonic::cleanup_phrase(&huge),
            huge,
            "input past the cap is returned unchanged"
        );
        // A normal-length phrase is still processed (not capped).
        let entropy = [
            0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e,
            0x8f, 0x90,
        ];
        let nospace: String = Mnemonic::from_entropy(&entropy, Language::ChineseSimplified)
            .unwrap()
            .phrase()
            .split(' ')
            .collect();
        assert!(Mnemonic::cleanup_phrase(&nospace).contains(IDEO_SP));
    }

    /// Entropy whose French encoding contains non-ASCII (accented) words —
    /// the fixture the any-language and NFC tests below share.
    const ANY_LANGUAGE_TEST_ENTROPY: [u8; 16] = [
        0x0c, 0x1e, 0x24, 0xe5, 0x91, 0x77, 0x79, 0xd2, 0x97, 0xe1, 0x4d, 0x45, 0xf1, 0x4e, 0x1a,
        0x1a,
    ];

    #[test]
    fn test_ambiguous_wordlist_phrase_is_seed_equivalent() {
        // This phrase (entropy 2aef2e023642257119dbff0ae316a5d4) is checksum-
        // valid under BOTH Chinese wordlists — the worst case for first-match-
        // wins auto-detection. It is seed-safe because to_seed hashes
        // `Mnemonic::phrase()`, which joins the matched word strings
        // themselves (a lossless round-trip of the input words), so whichever
        // list wins, the seed equals PBKDF2 over the sentence. The expected
        // value below is exactly that sentence-PBKDF2, computed independently
        // of this codebase — if the seed ever came to depend on which wordlist
        // matched, this assertion catches it.
        const DUAL_LIST_PHRASE: &str = "名 苗 壤 喜 七 隆 盾 竟 加 常 弄 幼";
        const DUAL_LIST_SEED_HEX: &str = "fbfe5b8c860317d75fc6f7de4057bc4e67bef2cf408e5b19e1eda451e50b6c65a4272d46317eda3121a36c561f9e84e83b7c3cc8b7a711d3e4c34640c2ecdd73";

        let mnemonic = Mnemonic::from_phrase(DUAL_LIST_PHRASE).expect("phrase must parse");
        assert!(matches!(
            mnemonic.language(),
            Language::ChineseSimplified | Language::ChineseTraditional
        ));
        assert_eq!(
            mnemonic.to_seed("").to_vec(),
            hex_conservative::decode_to_vec(DUAL_LIST_SEED_HEX).unwrap()
        );

        for language in [Language::ChineseSimplified, Language::ChineseTraditional] {
            let mnemonic = Mnemonic::from_phrase_in(DUAL_LIST_PHRASE, language).unwrap();
            assert_eq!(mnemonic.language(), language);
            assert_eq!(
                mnemonic.to_seed("").to_vec(),
                hex_conservative::decode_to_vec(DUAL_LIST_SEED_HEX).unwrap()
            );
        }
        assert!(Mnemonic::from_phrase_in(DUAL_LIST_PHRASE, Language::English).is_err());
    }

    #[test]
    fn test_from_phrase_seed_with_passphrase_reference_vector() {
        // Non-English + passphrase, pinned against an independently computed
        // reference (python: pbkdf2_hmac('sha512', NFKD(phrase),
        // NFKD('mnemonic'+'TREZOR'), 2048)). Entropy 000102…0f, official
        // French wordlist.
        const FRENCH_PHRASE: &str = "abaisser agréable inductif agréable éligible achat bolide boucle amateur exister dérober bloquer";
        const FRENCH_SEED_TREZOR_HEX: &str = "984ede340ea47fbf2794c9dcde0c4e2e92bf16a5e172083e0c734835c33c6f667a2c635ce38b0819fab9397c683692cc6f28523072d80b96e031022bbb532992";

        let mnemonic = Mnemonic::from_phrase(FRENCH_PHRASE).expect("French phrase must parse");
        assert_eq!(mnemonic.language(), Language::French);
        assert_eq!(
            mnemonic.to_seed("TREZOR").to_vec(),
            hex_conservative::decode_to_vec(FRENCH_SEED_TREZOR_HEX).unwrap()
        );
    }

    #[test]
    fn test_from_phrase_round_trip_all_languages() {
        for lang in Language::ALL {
            let phrase = Mnemonic::from_entropy(&ANY_LANGUAGE_TEST_ENTROPY, lang).unwrap().phrase();
            let parsed = Mnemonic::from_phrase(&phrase)
                .unwrap_or_else(|e| panic!("{lang:?} phrase must parse: {e}"));
            assert_eq!(parsed.language(), lang, "{lang:?} must be detected");
            assert_eq!(parsed.phrase(), phrase);
            let direct = Mnemonic::from_entropy(&ANY_LANGUAGE_TEST_ENTROPY, lang).unwrap();
            assert_eq!(parsed.to_seed(""), direct.to_seed(""), "{lang:?} seed must match");
        }
    }

    #[test]
    fn test_nfkd_zeroizing_normalizes_into_an_exact_size_buffer() {
        use unicode_normalization::UnicodeNormalization;
        let nfkd_phrase =
            Mnemonic::from_entropy(&ANY_LANGUAGE_TEST_ENTROPY, Language::French).unwrap().phrase();
        assert!(nfkd_zeroizing(&nfkd_phrase).is_none(), "NFKD input is used as it is");

        let nfc_phrase: String = nfkd_phrase.nfc().collect();
        assert_ne!(nfc_phrase, *nfkd_phrase);
        let normalized = nfkd_zeroizing(&nfc_phrase).expect("NFC input is normalized");
        assert_eq!(*normalized, *nfkd_phrase);
        assert_eq!(normalized.capacity(), normalized.len());
    }

    #[test]
    fn test_from_phrase_nfc_input_matches_nfkd() {
        use unicode_normalization::UnicodeNormalization;
        let mnemonic =
            Mnemonic::from_entropy(&ANY_LANGUAGE_TEST_ENTROPY, Language::French).unwrap();
        // `phrase()` renders wordlist entries, which BIP-39 stores in NFKD.
        let nfkd_phrase = mnemonic.phrase();
        let nfc_phrase: String = nfkd_phrase.nfc().collect();
        assert_ne!(
            nfc_phrase, *nfkd_phrase,
            "fixture must contain decomposable accents to cover NFC input"
        );
        let parsed = Mnemonic::from_phrase(&nfc_phrase).unwrap();
        assert_eq!(parsed.language(), Language::French);
        assert_eq!(parsed.to_seed(""), mnemonic.to_seed(""));
        let parsed = Mnemonic::from_phrase_in(&nfc_phrase, Language::French).unwrap();
        assert_eq!(parsed.to_seed(""), mnemonic.to_seed(""));
    }

    #[test]
    fn test_from_phrase_rejects_invalid() {
        let bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon \
                            abandon abandon abandon abandon";
        let gibberish = "definitely not a valid mnemonic in any supported wordlist language";
        for phrase in [bad_checksum, "", "   ", gibberish] {
            let err = Mnemonic::from_phrase(phrase).unwrap_err();
            // The message names the any-wordlist failure and keeps the
            // English parse diagnostics (unknown word, bad checksum) inside.
            assert!(
                err.to_string().contains("does not match any supported BIP-39 wordlist"),
                "unexpected error for {phrase:?}: {err}"
            );
        }
    }

    #[test]
    fn test_from_phrase_english_first() {
        // The ordering contract: English is tried first, so English phrases
        // keep parsing byte-identically to the pre-any-language behavior.
        assert_eq!(Language::ALL[0], Language::English);
        assert_eq!(Language::ALL.len(), 10);
        let phrase =
            Mnemonic::from_entropy(&ANY_LANGUAGE_TEST_ENTROPY, Language::English).unwrap().phrase();
        let parsed = Mnemonic::from_phrase(&phrase).unwrap();
        assert_eq!(parsed.language(), Language::English);
    }

    #[test]
    fn test_language_accessor_round_trips_all_languages() {
        // Exercises every arm of the bip39->key-wallet Language conversion.
        for lang in Language::ALL {
            let m = Mnemonic::from_entropy(&ANY_LANGUAGE_TEST_ENTROPY, lang).unwrap();
            assert_eq!(m.language(), lang);
        }
    }

    #[test]
    fn test_phrase_is_exact_size_in_every_language() {
        for language in Language::ALL {
            let mnemonic = Mnemonic::from_entropy(&[0x5a; 32], language).unwrap();
            let phrase = mnemonic.phrase();
            assert_eq!(phrase.capacity(), phrase.len(), "{language:?}");
            assert_eq!(phrase.split(' ').count(), 24, "{language:?}");
        }
    }

    #[test]
    fn test_from_str_parses_any_language() {
        let french =
            Mnemonic::from_entropy(&ANY_LANGUAGE_TEST_ENTROPY, Language::French).unwrap().phrase();
        let parsed: Mnemonic = french.parse().unwrap();
        assert_eq!(parsed.language(), Language::French);
        assert_eq!(parsed.phrase(), french);
    }

    #[test]
    #[cfg(feature = "bincode")]
    fn test_bincode_roundtrip_french_mnemonic() {
        let original =
            Mnemonic::from_entropy(&ANY_LANGUAGE_TEST_ENTROPY, Language::French).unwrap();
        let bytes = bincode::encode_to_vec(&original, bincode::config::standard()).unwrap();
        let (decoded, _): (Mnemonic, usize) =
            bincode::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
        assert_eq!(decoded.phrase(), original.phrase());
        assert_eq!(decoded.to_seed(""), original.to_seed(""));

        let (borrowed, _): (Mnemonic, usize) =
            bincode::borrow_decode_from_slice(&bytes, bincode::config::standard()).unwrap();
        assert_eq!(borrowed.phrase(), original.phrase());
        assert_eq!(borrowed.to_seed(""), original.to_seed(""));
    }

    #[test]
    #[cfg(feature = "bincode")]
    fn test_bincode_decode_rejects_invalid_utf8_phrase() {
        // Encoded the way a `String` is: a length, then the bytes.
        let bytes =
            bincode::encode_to_vec(vec![0x61u8, 0xff, 0x62], bincode::config::standard()).unwrap();
        let decoded: core::result::Result<(Mnemonic, usize), _> =
            bincode::decode_from_slice(&bytes, bincode::config::standard());
        assert!(matches!(decoded, Err(bincode::error::DecodeError::Utf8 { .. })));
        let borrowed: core::result::Result<(Mnemonic, usize), _> =
            bincode::borrow_decode_from_slice(&bytes, bincode::config::standard());
        assert!(matches!(borrowed, Err(bincode::error::DecodeError::Utf8 { .. })));
    }
}
