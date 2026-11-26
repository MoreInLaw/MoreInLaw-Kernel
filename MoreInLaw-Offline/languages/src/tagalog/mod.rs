//! Tagalog verb morphology wrapped around English loanwords — `nag-save`,
//! `i-export`, `nagsesave`. Stripping the affix exposes a root BM25 can already
//! match, which is mechanical in a way translation is not.
//!
//! Pure Tagalog (`nawawala`, `sulat`) has no English root and stays the model's
//! job. This only undresses words that were English underneath.

pub(super) const HINT: &str = "Filipino, often Taglish. A Filipino verb affix is \
    frequently wrapped around an English loanword (nag-save, i-export, nagsesave) — \
    the root inside it is the search term. A word with no English root (nawawala, \
    sulat, litrato) has to be translated outright.";

pub(super) const EXAMPLES: &str = include_str!("tagalog.txt");

pub(super) const REQUESTS: &str = include_str!("requests.txt");

pub(super) const GLOSSARY: &str = include_str!("glossary.txt");

/// Detection only, never sent to the model. See `markers.txt`.
const MARKERS: &str = include_str!("markers.txt");

/// Whether `text` reads as Filipino.
///
/// Three signals, because one is not enough. `roots` catches the affixed
/// loanwords (`nag-save`), the glossary catches the nouns (`sulat`), and the
/// markers catch the ordinary sentence that is neither — built out of particles
/// no Tagalog sentence can avoid.
///
/// Used to decide whether this register's examples are worth their room in the
/// prompt. A false positive costs prompt space; a false negative costs the
/// translation, so the signals are deliberately generous.
pub(super) fn looks_like(text: &str) -> bool {
    if roots(text).is_some() {
        return true;
    }
    let words: Vec<String> = text
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '-')
        .map(str::to_string)
        .filter(|word| !word.is_empty())
        .collect();

    let marker = |list: &str| {
        list.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .any(|entry| words.iter().any(|word| word == entry))
    };
    marker(MARKERS) || super::pairs(GLOSSARY).any(|(word, _)| words.iter().any(|w| w == word))
}

/// Whether `text` is Filipino by its words alone, for deciding what to translate.
///
/// Stricter than [`looks_like`], whose prefix strip reads "market", "niece" and
/// "instrument" as `ma`/`ni`/`i` on a stem: harmless in a search prompt, but
/// each such answer cost a ten-second translation that handed English back.
/// An affix counts here only where English has no such word: after a hyphen
/// (`nag-save`), or as one of the long verb prefixes (`nagbayad`).
pub(super) fn by_words(text: &str) -> bool {
    let words: Vec<String> = text
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '-')
        .map(str::to_string)
        .filter(|word| !word.is_empty())
        .collect();
    words
        .iter()
        .any(|word| is_marker(word) || plainly_affixed(word))
        || super::pairs(GLOSSARY).any(|(entry, _)| words.iter().any(|w| w == entry))
}

const HYPHEN_AFFIXES: &[&str] = &[
    "nakaka", "nagpa", "magpa", "maka", "naka", "nag", "mag", "pag", "ipa", "pa", "ma", "na", "ka",
    "i",
];
const LONG_PREFIXES: &[&str] = &["nakaka", "nagpa", "pinag", "nagka", "magpa", "nag"];

fn plainly_affixed(word: &str) -> bool {
    if let Some((affix, root)) = word.split_once('-') {
        return HYPHEN_AFFIXES.contains(&affix) && root.len() >= 3;
    }
    LONG_PREFIXES
        .iter()
        .any(|prefix| word.starts_with(prefix) && word.len() >= prefix.len() + 3)
}

/// Whether `word`, lowercased, is one of the particles in `markers.txt`.
pub(super) fn is_marker(word: &str) -> bool {
    MARKERS
        .lines()
        .map(str::trim)
        .any(|entry| !entry.starts_with('#') && entry == word)
}

/// Verb prefixes, longest first so `nagpa` wins over `nag`.
const PREFIXES: &[&str] = &[
    "nakaka", "nagpa", "pinag", "nagka", "magpa", "nag", "mag", "nap", "nam", "nan", "pag", "ipa",
    "na", "ma", "ka", "ni", "i",
];

/// English roots hiding under Filipino verb affixes, or `None` if none surfaced.
///
/// Offered to the model beside the original, never instead of it: a strip that
/// guesses wrong is noise in the prompt rather than a lost search term.
pub(super) fn roots(text: &str) -> Option<String> {
    let mut found: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        if let Some(root) = root_of(word) {
            if !found.contains(&root) {
                found.push(root);
            }
        }
    }
    (!found.is_empty()).then(|| found.join(" "))
}

fn root_of(word: &str) -> Option<String> {
    let cleaned: String = word
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();

    // `nag-save`, `i-export`: the hyphen already marks where the root starts.
    let candidate = match cleaned.rsplit_once('-') {
        Some((prefix, root)) if !prefix.is_empty() && !root.is_empty() => root.to_string(),
        _ => strip_prefix(&cleaned)?,
    };

    let candidate = undouble(&candidate);
    (candidate.len() >= 3 && candidate != cleaned).then_some(candidate)
}

fn strip_prefix(word: &str) -> Option<String> {
    PREFIXES
        .iter()
        .find(|prefix| word.len() > prefix.len() + 2 && word.starts_with(**prefix))
        .map(|prefix| word[prefix.len()..].to_string())
}

/// Undoes the CV reduplication that marks the imperfective: `se·save` -> `save`.
fn undouble(root: &str) -> String {
    let chars: Vec<char> = root.chars().collect();
    if chars.len() > 4 && chars[0] == chars[2] && !chars[0].is_ascii_digit() {
        return chars[2..].iter().collect();
    }
    root.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hyphenated_loanword_gives_up_its_english_root() {
        assert_eq!(roots("hindi ako maka-save").as_deref(), Some("save"));
        assert_eq!(roots("ayaw mag-export").as_deref(), Some("export"));
    }

    #[test]
    fn an_imperfective_loses_both_the_prefix_and_the_doubling() {
        // `nagsesave` is nag + se + save; stripping only the prefix leaves
        // `sesave`, which matches nothing.
        assert_eq!(roots("nagsesave").as_deref(), Some("save"));
        assert_eq!(roots("nagdownload").as_deref(), Some("download"));
    }

    #[test]
    fn plain_english_keeps_its_hands_to_itself() {
        // Every word here could be read as prefix + stem; none may be, or the
        // line this feeds becomes noise on the common path.
        assert_eq!(roots("the app crashed while saving"), None);
    }

    #[test]
    fn a_pure_tagalog_word_is_left_for_the_model() {
        // `nawawala` has no English underneath, so whatever falls out is not a
        // search term — the model translates this one.
        assert_eq!(roots("sulat litrato"), None);
    }
}
