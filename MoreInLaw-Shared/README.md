# MoreInLaw-Shared

Crates both MoreInLaw apps use. Released together with tags like `moreinlaw-shared-v0.1.0`.

A Shared crate builds everywhere either app runs: desktop, Android, iOS, the server and wasm in the browser. That keeps it to plain Rust and `serde`, with no runtime, no database and no Nostr types in its public API (the two apps use different Nostr versions). Offline and Online crates use these by path and re-export what apps need.

No crates yet. See the root README for how to add one.
