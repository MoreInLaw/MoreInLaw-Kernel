//! Jejemon orthography: digits standing in for letters, stretched letters,
//! erratic capitalisation.
//!
//! Deciphering is a fixed substitution, so it belongs in code rather than in
//! the rewrite prompt — it leaves the model only the translation to do.

pub(super) const HINT: &str = "Filipino internet spelling: digits stand in for letters \
    (4=a, 3=e, 1=i, 0=o, 5=s, 7=t), letters are stretched, and capitalisation is random. \
    Read the word underneath first, then translate it.";

pub(super) const EXAMPLES: &str = include_str!("jejemon.txt");

pub(super) const REQUESTS: &str = include_str!("requests.txt");

/// None of its own: deciphered jejemon is Tagalog, so Tagalog's glossary already
/// covers it and a second copy would be prompt weight for nothing.
pub(super) const GLOSSARY: &str = "";

/// Digits users type for letters. `8`/`9`/`2`/`6` are left alone: they carry no
/// settled jejemon reading and appear in real identifiers.
const SUBSTITUTIONS: &[(char, char)] = &[
    ('4', 'a'),
    ('3', 'e'),
    ('1', 'i'),
    ('0', 'o'),
    ('5', 's'),
    ('7', 't'),
];

pub(super) const SHORTHAND: &str = include_str!("shorthand.txt");

/// Whether `text` reads as jejemon.
///
/// Where the digits sit is the tell. Jejemon puts them inside a word
/// (`n4w4wal4`, `nApiNd0t`); a type or hash name puts them on the end (`u32`,
/// `sha256`, `base64`), and panic messages are full of those. So a digit
/// followed by a letter counts and a trailing one does not — plus any word the
/// shorthand table knows, however it is spelled.
pub(super) fn looks_like(text: &str) -> bool {
    text.split_whitespace().any(|word| {
        let lower = word.to_lowercase();
        if shorthand_of(&lower).is_some() {
            return true;
        }
        let chars: Vec<char> = lower.chars().collect();
        let interleaved = chars.windows(2).any(|pair| {
            SUBSTITUTIONS.iter().any(|(from, _)| *from == pair[0]) && pair[1].is_ascii_alphabetic()
        });
        let stretched = chars
            .windows(3)
            .any(|run| run[0].is_ascii_alphabetic() && run[0] == run[1] && run[1] == run[2]);
        // `wl4` reads as nothing until the digits are undone, and as `wala`
        // after — so the table gets a second look at the substituted form.
        interleaved || stretched || shorthand_of(&undo_substitutions(&lower)).is_some()
    })
}

/// Plain reading of `text`, or `None` when nothing looked jejemon.
///
/// Two passes, because jejemon is two things. The digit swaps are reversible by
/// rule; the dropped vowels (`wla`, `tlga`, `kmusta`) are not, and come from
/// [`SHORTHAND`]. Phrases go first: `la ka` means `wala ka`, which neither word
/// says alone.
///
/// The result is offered to the model alongside the original, never in place of
/// it: the same substitutions would corrupt `u32` and `sha256`, which panic
/// messages are full of.
pub(super) fn decipher(text: &str) -> Option<String> {
    let lowered = text.to_lowercase();
    let phrased = expand_phrases(&lowered);
    let plain: Vec<String> = phrased.split_whitespace().map(decipher_word).collect();
    let joined = plain.join(" ");
    (joined != lowered.split_whitespace().collect::<Vec<_>>().join(" ")).then_some(joined)
}

/// Multi-word shorthand, longest first so `kmusta n` wins over `kmusta`.
fn expand_phrases(lowered: &str) -> String {
    let mut phrases: Vec<(&str, &str)> = super::pairs(SHORTHAND)
        .filter(|(from, _)| from.contains(' '))
        .collect();
    phrases.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));

    let mut out = lowered.to_string();
    for (from, to) in phrases {
        if out.contains(from) {
            out = out.replace(from, to);
        }
    }
    out
}

/// The plain word for one token, or `None` if the table does not know it.
fn shorthand_of(word: &str) -> Option<&'static str> {
    let bare = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '\'');
    super::pairs(SHORTHAND)
        .filter(|(from, _)| !from.contains(' '))
        .find(|(from, _)| *from == bare)
        .map(|(_, to)| to)
}

fn decipher_word(word: &str) -> String {
    let lower = word.to_lowercase();
    // Before the digit pass: `d2` and `4` are shorthand, not substitutions.
    if let Some(plain) = shorthand_of(&lower) {
        return plain.to_string();
    }
    let undone = undo_substitutions(&lower);
    // Again afterwards: `wl4` is a digit swap over shorthand, and only reads as
    // `wala` once both passes have run.
    shorthand_of(&undone).map(str::to_string).unwrap_or(undone)
}

/// The digit swaps and stretched letters undone, with no table involved.
fn undo_substitutions(lower: &str) -> String {
    let has_letter = lower.chars().any(|c| c.is_ascii_alphabetic());
    let mapped: Vec<char> = lower
        .chars()
        .map(
            |ch| match SUBSTITUTIONS.iter().find(|(from, _)| *from == ch) {
                Some((_, to)) if has_letter => *to,
                _ => ch,
            },
        )
        .collect();

    let mut out = String::with_capacity(mapped.len());
    let mut at = 0;
    while at < mapped.len() {
        let ch = mapped[at];
        let run = mapped[at..].iter().take_while(|c| **c == ch).count();
        // Three or more is a stretched letter; two is `buffer` and `error`.
        for _ in 0..if run >= 3 { 1 } else { run } {
            out.push(ch);
        }
        at += run;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digit_spelling_reads_back_as_the_word_it_hid() {
        // The case measured on device, where the model read the `Api` inside
        // the word as the literal term and returned "API call".
        assert_eq!(decipher("nApiNd0t").as_deref(), Some("napindot"));
        assert_eq!(
            decipher("n4w4wal4 ung sul4t").as_deref(),
            Some("nawawala ung sulat")
        );
    }

    #[test]
    fn a_stretched_letter_collapses_but_an_english_double_survives() {
        assert_eq!(decipher("crashhhh").as_deref(), Some("crash"));
        assert_eq!(decipher("buffer error"), None);
    }

    #[test]
    fn plain_english_is_left_alone() {
        assert_eq!(decipher("the app crashed while saving"), None);
    }

    #[test]
    fn a_dropped_vowel_is_looked_up_because_it_cannot_be_derived() {
        // The half the digit rules never touched: nothing in `wla` says which
        // vowel went, so this is a table lookup and the table is the feature.
        assert_eq!(decipher("wla ung sulat").as_deref(), Some("wala ung sulat"));
        assert_eq!(decipher("tlga slmt").as_deref(), Some("talaga salamat"));
        assert_eq!(decipher("d2 lng aq").as_deref(), Some("dito lang ako"));
    }

    #[test]
    fn a_digit_swap_over_shorthand_needs_both_passes() {
        // `wl4` is `wla` written with a digit: the substitution has to run
        // before the lookup can recognise it.
        assert_eq!(decipher("wl4").as_deref(), Some("wala"));
        assert_eq!(decipher("h'nd").as_deref(), Some("hindi"));
    }

    #[test]
    fn a_phrase_beats_the_words_it_is_made_of() {
        // `la ka` is `wala ka`, which neither word says on its own.
        assert_eq!(decipher("la ka nun").as_deref(), Some("wala ka nun"));
        assert_eq!(decipher("kmusta n").as_deref(), Some("kumusta na"));
    }

    #[test]
    fn a_type_or_hash_name_does_not_make_a_report_jejemon() {
        // Panic messages are full of these, so this is the common English
        // report rather than a corner.
        assert!(!looks_like("u32 overflow in the decoder"));
        assert!(!looks_like("sha256 mismatch on the utf8 payload"));
        assert!(!looks_like("base64 decode failed"));
        assert!(!looks_like("the app crashed while saving"));
    }

    #[test]
    fn a_digit_inside_a_word_still_reads_as_jejemon() {
        assert!(looks_like("n4w4wal4 ung sul4t"));
        assert!(looks_like("nApiNd0t q0h"));
        assert!(looks_like("crashhhh"));
        assert!(looks_like("wla ung sulat"));
        assert!(looks_like("wl4"));
    }

    #[test]
    fn a_type_name_is_still_mangled_which_is_why_we_never_replace() {
        // Pinned deliberately: this is the reason `decipher` output is offered
        // alongside the original rather than instead of it.
        assert_eq!(decipher("u32 overflow").as_deref(), Some("ue2 overflow"));
    }
}
