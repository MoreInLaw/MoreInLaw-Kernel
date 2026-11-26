# moreinlaw-offline-languages

Tells whether a user's text is written in Tagalog (often Taglish) or jejemon, the Filipino internet spelling that swaps letters for digits, and gives a prompt what it needs to read it: a hint per register, a word list, example rewrites, and mechanical re-readings such as `nApiNd0t` → `napindot` or `isave` → `save`.

Used by MoreInLaw (the Tauri app) to decide when to translate a request before the on-device model reads it, and to teach the source search how users write.

## Install

```toml
moreinlaw-offline-languages = { git = "https://relay.ngit.dev/npub10s66qv7qjlrvpscqt87nguln2ug69d39j2qnk74agkgz07dswhvs0hw08v/MoreInLaw-Kernel.git", tag = "moreinlaw-offline-v0.1.0" }
```

## Usage

```rust
use moreinlaw_offline_languages::{in_a_register, needs_translation, readings, tokenize};

assert!(in_a_register("Bakit hindi gumagana ang app?"));
assert!(!needs_translation("the app crashed while saving"));

// Accents are dropped, so the token matches the unaccented spelling.
assert_eq!(tokenize("Pagsasalín ng sulat"), ["pagsasalin", "ng", "sulat"]);

// One re-reading per register found: jejemon digits decoded, Filipino verb prefixes stripped.
let lines = readings("nApiNd0t q0h nagsesave");
assert_eq!(lines.len(), 2);
```

## Edge cases

- `tokenize` splits on anything that is not a letter or digit in any script, lowercases, and drops combining marks, so `pagsasalín` and `pagsasalin` give the same token.
- `in_a_register` is loose on purpose: it reads "market" or "24th" as Filipino. Use `needs_translation` to decide whether to spend a model pass, since it sets ordinals aside.
- Plain English gives empty results: `readings` returns no lines and `register_notes` returns `""`.
