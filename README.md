# MoreInLaw-Kernel

Rust crates shared by the MoreInLaw apps. Cargo pulls them straight from our git servers by tag, so nothing is published to crates.io and nothing leaves the team.

## Categories

Every top-level folder is a category. Each one releases on its own, with its own tag.

| Folder | For | Package names | Release tag |
|---|---|---|---|
| `MoreInLaw-Offline/` | The Tauri app on desktop, Android and iOS | `moreinlaw-offline-<crate>` | `moreinlaw-offline-vX.Y.Z` |
| `MoreInLaw-Online/` | The actix backend and the mls-wasm browser module | `moreinlaw-online-<crate>` | `moreinlaw-online-vX.Y.Z` |
| `MoreInLaw-Shared/` | Code both apps need | `moreinlaw-shared-<crate>` | `moreinlaw-shared-vX.Y.Z` |

A Shared crate has to build for every target either app builds for, wasm included, so it keeps to plain Rust and `serde`. Each category's README has its rules.

## How the pieces fit

```text
                      MoreInLaw-Kernel (this repo)
   ┌────────────────────┬────────────────────┬────────────────────┐
   │ MoreInLaw-Offline/ │ MoreInLaw-Shared/  │ MoreInLaw-Online/  │
   └─────────┬──────────┴───┬────────────┬───┴─────────┬──────────┘
             │  path dep    │            │  path dep   │
             │◄─────────────┘            └────────────►│
             │                                         │
     tag moreinlaw-offline-v*                tag moreinlaw-online-v*
             │                                         │
             ▼                                         ▼
   MoreInLaw-Offline app                    MoreInLaw-Online backend
   (mil-offline/src-tauri)                  (webrtc/src-rust, mls-wasm)
```

Offline and Online crates depend on Shared crates by path (`path = "../../MoreInLaw-Shared/<crate>"`). Shared crates never depend on Offline or Online.

When an app needs a Shared type, it gets it from the category crate that re-exports it (`pub use moreinlaw_shared_ids as ids;`), not from a second dependency on the Shared tag. Two tags mean two copies of the Shared crate, and cargo treats their types as different, so passing one where the other is expected fails to compile.

## Using a crate

```toml
[dependencies]
moreinlaw-offline-sync = { git = "https://relay.ngit.dev/npub10s66qv7qjlrvpscqt87nguln2ug69d39j2qnk74agkgz07dswhvs0hw08v/MoreInLaw-Kernel.git", tag = "moreinlaw-offline-v0.1.0" }
```

Every crate from the same category should use the same tag. Cargo records the exact commit in the app's `Cargo.lock`, so a build never picks up new code until someone changes the tag.

## Release process

```text
 1. write the crate       <category>/<crate>/ with Cargo.toml, README.md, src/lib.rs
          │
 2. test                  cargo fmt -p <package> --check
          │               cargo test -p <package>         (README example runs too)
          ▼
 3. commit and push       git push origin main             (ngit sends it to all 4 git servers)
          │
 4. bump the version      every crate in the category goes to the new version
          │
 5. tag and push          git tag moreinlaw-offline-v0.2.0
          │               git push origin main --tags
          ▼
 6. update the app        change tag = "..." in the app's Cargo.toml, then cargo update -p <package>
          │
 7. check the registry    http://192.168.1.90:8790 shows the release within 5 minutes
```

Steps 1 to 3 can happen any number of times. Commits on `main` that aren't in a tag yet show up in the registry as unreleased changes for their category, so you can see what the next release will ship.

A pushed tag is what the apps build against. Tags are never moved or deleted; a bad release gets fixed by tagging the next version.

## Adding a crate

1. Pick the category. If both apps need it, it goes in Shared.
2. Create `<category>/<crate>/`. The package name is the category slug plus the folder name, so `MoreInLaw-Shared/ids` is `moreinlaw-shared-ids`.
3. If the category is new, add `"<category>/*"` to `members` in the root `Cargo.toml`.
4. Write a `README.md` with what the crate does, the install line and a usage example. `src/lib.rs` starts with `#![doc = include_str!("../README.md")]`, so the example is tested with the code and the registry shows the same page.
5. Follow the release process above when it's ready.

## Where it lives

The repo is announced on Nostr and mirrored to four git servers: relay.ngit.dev, gitnostr.com, ngit.danconwaydev.com and git.shakespeare.diy. The URL in app `Cargo.toml` files points at relay.ngit.dev; the other three are fallbacks if it goes down.

- Clone: `git clone nostr://npub10s66qv7qjlrvpscqt87nguln2ug69d39j2qnk74agkgz07dswhvs0hw08v/relay.ngit.dev/MoreInLaw-Kernel`
- Browse: https://gitworkshop.dev/npub10s66qv7qjlrvpscqt87nguln2ug69d39j2qnk74agkgz07dswhvs0hw08v/relay.ngit.dev/MoreInLaw-Kernel
- Registry and server health: http://192.168.1.90:8790 (office network only)

To push, you need to be a maintainer. If you were invited, run `ngit repo accept` in your clone first.
