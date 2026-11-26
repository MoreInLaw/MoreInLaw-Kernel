#![doc = include_str!("../README.md")]

//! The registers users write in, and the examples that teach the rewrite pass
//! to read them.
//!
//! One directory per register, each owning its `HINT`, its `EXAMPLES` file and
//! whatever mechanical re-reading it has. Adding a language is a directory plus
//! one entry in [`ALL`].
//!
//! Kept out of the app's retrieval chunks: files of user vocabulary would rank
//! as the top hit for the very queries they exist to translate.

mod jejemon;
mod tagalog;

use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;

/// A register the rewrite pass is taught to expect.
pub(crate) struct Language {
    pub(crate) name: &'static str,
    /// What the model needs to know to read it. A bare name is not enough:
    /// dropping this from the prompt is what let `nApiNd0t` come back as
    /// "API call".
    hint: &'static str,
    /// `report => english keywords`, one per line, `#` for comments.
    examples: &'static str,
    /// The same for requests for a change, shown only to a suggestion.
    requests: &'static str,
    /// `word => english`, same format. `""` when the register borrows another's.
    glossary: &'static str,
    /// Whether a report reads as this register.
    looks_like: fn(&str) -> bool,
    /// Registers to include whenever this one is present. Jejemon is Tagalog
    /// underneath, so its examples alone would teach the spelling and not the
    /// language.
    implies: &'static [&'static str],
}

pub(crate) const ALL: &[Language] = &[
    Language {
        name: "Tagalog",
        hint: tagalog::HINT,
        examples: tagalog::EXAMPLES,
        requests: tagalog::REQUESTS,
        glossary: tagalog::GLOSSARY,
        looks_like: tagalog::looks_like,
        implies: &[],
    },
    Language {
        name: "jejemon",
        hint: jejemon::HINT,
        examples: jejemon::EXAMPLES,
        requests: jejemon::REQUESTS,
        glossary: jejemon::GLOSSARY,
        looks_like: jejemon::looks_like,
        implies: &["Tagalog"],
    },
];

/// True when `text` reads as Tagalog or jejemon rather than plain English.
///
/// `present_in`, not `detected`: the latter fires only when a verb prefix
/// strips or jejemon digits decode, so "Bakit hindi gumagana ang app?" read as
/// English and `guard::unknown_to_app` refused it before any translation.
pub fn in_a_register(text: &str) -> bool {
    !present_in(text).is_empty()
}

/// What a prompt should say about the register `text` is written in: how to read it,
/// its word list, and any mechanical re-reading, or `""` for plain English.
pub fn register_notes(text: &str) -> String {
    let mut parts = Vec::new();
    let hints = hints_for(text);
    if !hints.is_empty() {
        parts.push(format!(
            "The answer is written in {}:\n{hints}",
            names_in(text)
        ));
    }
    let glossary = glossary_block(text);
    if !glossary.is_empty() {
        parts.push(glossary);
    }
    parts.extend(readings(text).into_iter().map(|(_, line)| line));
    parts.join("\n")
}

/// FTS5's `unicode61` with its default `remove_diacritics=1`: letters and digits
/// of any script are token characters, everything else separates, lowercase,
/// accents dropped.
///
/// Differs from a plain ASCII tokenizer on non-ASCII text only: that one splits
/// `pagsasalín` at the accent, this one reads it as `pagsasalin`.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.nfd() {
        if is_combining_mark(ch) {
            continue;
        }
        if ch.is_alphanumeric() {
            current.extend(ch.to_lowercase());
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// The example lines of every register, English first. The rewrite pass's tests read them to
/// keep an example from being a test case.
pub const REQUESTS: [&str; 3] = [ENGLISH_REQUESTS, tagalog::REQUESTS, jejemon::REQUESTS];

/// Whether `text` should be translated before the model reads it: Filipino by
/// its words, or jejemon once ordinals are set aside ("24th" is a date, not
/// `24` swapped for letters).
///
/// Stricter than [`in_a_register`], which the source search keeps as it is:
/// that one reads "market" or "24th" as Filipino, and each false hit here cost
/// the user a ten-second model pass that returned the English unchanged.
pub fn needs_translation(text: &str) -> bool {
    let without_ordinals: Vec<&str> = text
        .split_whitespace()
        .filter(|word| !is_ordinal(word))
        .collect();
    let text = without_ordinals.join(" ");
    tagalog::by_words(&text) || jejemon::looks_like(&text)
}

fn is_ordinal(word: &str) -> bool {
    let word = word
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_lowercase();
    let digits = word.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit())
        && matches!(&word[digits.len()..], "st" | "nd" | "rd" | "th")
}

/// The registers `text` is written in, with whatever they imply.
///
/// Examples and glossary are two thirds of the prompt, and prefill is paid on
/// every draft, so a report gets only the registers it is actually written in.
pub(crate) fn present_in(text: &str) -> Vec<&'static Language> {
    let mut names: Vec<&'static str> = Vec::new();
    for language in ALL {
        if (language.looks_like)(text) {
            names.push(language.name);
            names.extend(language.implies);
        }
    }
    ALL.iter().filter(|l| names.contains(&l.name)).collect()
}

impl Language {
    fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        pairs(self.examples)
    }

    fn glossary_pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        pairs(self.glossary)
    }
}

/// `left => right` lines, `#` for comments. The shared format of every table in
/// this directory.
fn pairs(source: &str) -> impl Iterator<Item = (&str, &str)> {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| line.split_once("=>"))
        .map(|(left, right)| (left.trim(), right.trim()))
        .filter(|(left, right)| !left.is_empty() && !right.is_empty())
}

/// The few-shot block for `text`, or `""` when it needs none.
///
/// Only the registers actually present. A plain English report gets an empty
/// block, which is the common path and the one that was paying most for this.
pub fn examples_block(text: &str, asks_for_change: bool) -> String {
    let registers = present_in(text);
    let line = |(report, english): (&str, &str)| format!("{report} => {english}");
    let reports: Vec<String> = registers
        .iter()
        .flat_map(|language| language.pairs())
        .map(line)
        .collect();
    if !asks_for_change {
        return if reports.is_empty() {
            String::new()
        } else {
            format!("Examples:\n{}", reports.join("\n"))
        };
    }
    /* A request names no failure, and shown only reports the model invented
    one: an older-reports request came back as "missing". Requests first, and
    labelled, so the reports still teach the register without the failure. */
    let mut requests: Vec<String> = pairs(ENGLISH_REQUESTS).map(line).collect();
    requests.extend(
        registers
            .iter()
            .flat_map(|language| pairs(language.requests))
            .map(line),
    );
    let mut block = format!(
        "Examples of requests for a change:\n{}",
        requests.join("\n")
    );
    if !reports.is_empty() {
        block.push_str(&format!(
            "\n\nExamples of reports of something broken:\n{}",
            reports.join("\n")
        ));
    }
    block
}

/// Requests for a change in English, shown to every suggestion whatever it is written in.
const ENGLISH_REQUESTS: &str = include_str!("requests.txt");

/// The word list for `text`, or `""` when it needs none.
///
/// Separate from [`examples_block`] because a term survives being read out of
/// order and a sentence does not: these are the words that carry the search.
pub fn glossary_block(text: &str) -> String {
    let mut lines = Vec::new();
    for language in present_in(text) {
        for (word, english) in language.glossary_pairs() {
            lines.push(format!("{word} = {english}"));
        }
    }
    if lines.is_empty() {
        return String::new();
    }
    format!("Word list:\n{}", lines.join("\n"))
}

/// The registered register names, for the prompt's own wording.
#[cfg(test)]
fn names() -> String {
    ALL.iter().map(|l| l.name).collect::<Vec<_>>().join(", ")
}

/// The names of the registers `text` is in, or `""` for plain English.
pub fn names_in(text: &str) -> String {
    present_in(text)
        .iter()
        .map(|l| l.name)
        .collect::<Vec<_>>()
        .join(" and ")
}

/// One `name: hint` line per register present in `text`.
pub fn hints_for(text: &str) -> String {
    present_in(text)
        .iter()
        .map(|l| format!("- {}: {}", l.name, l.hint))
        .collect::<Vec<_>>()
        .join("\n")
}

/// One `name: hint` line per language, so the model is told how to read each.
#[cfg(test)]
fn hints() -> String {
    ALL.iter()
        .map(|l| format!("- {}: {}", l.name, l.hint))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Mechanical re-readings of `text`, one line per register that has one.
///
/// Each is offered to the model beside the original, never instead of it: the
/// jejemon substitutions would corrupt `u32`, and a wrong affix strip is a
/// guess. Adding a register with a mechanical step adds a line here.
pub fn readings(text: &str) -> Vec<(&'static str, String)> {
    // Gated on the register being present, not just on the rule firing: the
    // substitutions turn `u32` into `ue2`, which is noise on an English report.
    let jejemon_line = deciphered(text).map(|plain| {
        (
            "jejemon",
            format!("Same report with the jejemon spelling written out: {plain}"),
        )
    });

    [
        jejemon_line,
        tagalog::roots(text).map(|roots| {
            (
                "Tagalog",
                format!("English words found under Filipino verb prefixes: {roots}"),
            )
        }),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// `text` with any jejemon spelling written out, or `None` when it has none.
pub fn deciphered(text: &str) -> Option<String> {
    jejemon::looks_like(text)
        .then(|| jejemon::decipher(text))
        .flatten()
}

/// A Filipino particle is grammar, never something to search for, even when the
/// code happens to spell it: the address parser lists `nasa` as a location cue.
pub fn is_particle(word: &str) -> bool {
    tagalog::is_marker(&word.to_lowercase())
}

/// The glossary meaning of every glossary word in `text`, jejemon read
/// deciphered, so a rewrite that dropped one can have it put back.
pub fn glossed(text: &str) -> Vec<String> {
    glossary_hits(text)
        .into_iter()
        .flat_map(|(_, english)| tokenize(english))
        .collect()
}

/// The glossary words `text` uses, with their meaning, jejemon read deciphered.
pub fn glossary_hits(text: &str) -> Vec<(&'static str, &'static str)> {
    let plain = format!("{text} {}", deciphered(text).unwrap_or_default());
    let words: std::collections::HashSet<String> = tokenize(&plain).into_iter().collect();
    present_in(text)
        .into_iter()
        .flat_map(|language| language.glossary_pairs())
        .filter(|(word, _)| words.contains(*word))
        .collect()
}

/// English roots under Filipino verb prefixes (`isave` → `save`), if any.
pub fn verb_roots(text: &str) -> Option<String> {
    tagalog::roots(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_register_has_example_lines() {
        for file in super::REQUESTS {
            assert!(
                file.lines()
                    .any(|l| !l.starts_with('#') && l.contains(" => ")),
                "a requests file has no example line"
            );
        }
    }

    #[test]
    fn every_language_ships_at_least_one_usable_example() {
        // A language registered with an unparsable file would silently teach
        // the rewrite pass nothing.
        for language in ALL {
            assert!(
                language.pairs().count() > 0,
                "{} has no parsable examples",
                language.name
            );
        }
    }

    #[test]
    fn the_block_carries_every_language_and_no_comment_lines() {
        // A jejemon report pulls in Tagalog too, so one query reaches both.
        let block = examples_block("n4w4wal4 ung sul4t", false);
        assert!(block.contains("nawawala ang sulat"));
        assert!(block.contains("n4w4wal4"));
        assert!(!block.contains('#'));
    }

    #[test]
    fn every_language_tells_the_model_how_to_read_it() {
        // A bare name taught the model nothing and cost a real retrieval.
        for language in ALL {
            assert!(
                !language.hint.trim().is_empty(),
                "{} has no hint",
                language.name
            );
            assert!(
                hints().contains(language.hint.trim()),
                "{} hint missing",
                language.name
            );
        }
    }

    #[test]
    fn a_plain_english_report_gets_no_re_readings() {
        // These lines are prompt weight on every draft, English ones included.
        assert!(readings("the app crashed while saving the vector cache").is_empty());
    }

    #[test]
    fn each_register_contributes_its_own_reading() {
        let both = readings("nApiNd0t q0h nagsesave");
        assert_eq!(both.len(), 2, "expected one line per register: {both:?}");
        assert!(both[0].1.contains("napindot"));
        assert!(both[1].1.contains("save"));
        let names: Vec<&str> = both.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, vec!["jejemon", "Tagalog"]);
        assert!(readings("the app crashed while saving").is_empty());
    }

    #[test]
    fn a_language_name_appears_once() {
        let mut seen = std::collections::HashSet::new();
        for language in ALL {
            assert!(
                seen.insert(language.name),
                "{} is registered twice",
                language.name
            );
        }
        assert!(names().contains("Tagalog"));
    }
}
