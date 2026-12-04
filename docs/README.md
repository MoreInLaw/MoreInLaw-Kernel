# MoreInLaw Kernel, explained

The kernel is a small Rust library holding the rules every copy of MoreInLaw must share. An organization can rename the app, restyle it and rebuild every screen. While it keeps these rules unchanged, the other organizations can still find it, trust it and count its verifications.

If a copy edits these rules it still runs, but nobody else sees it. Other servers refuse its messages and it refuses theirs.

| 12 modules | 9 event kinds | 10 default relays | 0 I/O of its own |
|---|---|---|---|

This page has four parts, the same as the kernel visualizer: what the kernel does, what it protects against, how the network stays connected, and what happens when things go wrong.

## Part 1: What it does

### What goes in the kernel

Something belongs here if two servers must agree on it byte for byte to understand each other. If one server could change it without the others noticing, it stays out.

| In the kernel | Left to each organization |
|---|---|
| Event kinds, tags and the schema version | Screens, branding and wording |
| How a registration, list or badge is built and checked | Where data is stored |
| The web paths servers and the app call | Extra relays on top of the defaults |
| Size limits and time windows | Timers, retries and logging |

The kernel does no input or output of its own. It never touches a database, the network, files or the clock unless the caller passes them in. The server does that work and calls the kernel to build or check things. That keeps every function easy to test and gives the same answer on every server.

### Who talks to whom

![The phone app calls an organization's server. Servers publish signed events to relays, and other servers and the phone app read them. Servers prove each other's address and ask each other for verified lists with signed requests. The maintainer publishes directory entries.](diagrams/who-talks-to-whom.svg)

Your organization's server sits in the middle. It answers the phone app, posts signed events to relays, and proves itself to other organizations. Every arrow follows a rule from the kernel.

Relays are public servers that store and pass on signed messages (Nostr events). Each kind of message has a number, such as 30779 for a registration. Anyone can read a message, and the signature shows who wrote it, so a reader can check it without trusting the relay.

### How an organization joins the network

![Six steps: the Host fills in its details, signs them and sends them to relays, others read and check the registration, others visit its site to prove it, it is added to their list of organizations, and others vouch for it.](diagrams/joining.svg)

Each box names the kernel module that does that step. A step that fails a check stops there, and the organization does not appear on other servers.

Every registration must list at least one of the 10 default relays, so everyone can find it. An organization may add its own relays on top, but it cannot replace the defaults.

To prove an address, another server opens the organization's website and asks `/api/host_identity` "who are you?". The answer must name the same key and slug as the signed registration, and the API must live on the organization's own site. This stops someone from claiming another organization's website.

### How a lawyer gets listed and booked

![Five steps: the lawyer sends signed papers, the Host checks them, the Host approves with a badge and a roster entry, the app shows the lawyer in a list, and a client books a free time.](diagrams/lawyer-flow.svg)

A lawyer applies in the phone app by signing a manifest with three encrypted files: an affidavit, an ID card and a selfie. The organization checks it with the kernel. Once the organization approves the lawyer, it publishes a badge and adds them to its roster. The app then lists the lawyer, and clients see their free times. Busy times are posted with no client names or case details.

## Part 2: What it protects against

### Every request passes the same checks

![An incoming request passes five checks in turn: public address only, API on its own site, signature and site match, signed in the last 60 seconds, and only known fields. Failing any one refuses it.](diagrams/checks.svg)

These are the main checks the kernel runs before it trusts anything. Each server runs the same code, so an attack refused by one is refused by all.

| Attack | What stops it | Result |
|---|---|---|
| Pointing the proof at a private address such as 100.64.0.1 or 192.168.x.x, to make a server attack its own network | `proof` only connects to public internet addresses | Blocked |
| Claiming a real organization's website but listing an attacker's API | `proof` requires the API to live on the same site or a subdomain | Blocked |
| Reusing a sign-in made for one organization to log in to another | `api` checks the signature and that the signed note names this exact site | Blocked |
| Replaying an old server-to-server request, or sending one from a badly wrong clock | `nip98` refuses notes more than 60 seconds off, or made for another URL or method | Blocked |
| Sneaking extra fields or `../` paths into a lawyer's papers | `manifest` refuses unknown fields and file keys outside the lawyer's own folder | Blocked |
| A lawyer whose key was stolen staying "verified" | `api` marks a compromised key as revoked, even if it was approved | Blocked |
| A screenshot used as proof of payment for a booking | `api` refuses screenshot proof and any non-https booking link | Blocked |

## Part 3: How it stays connected

### No single relay can cut an organization off

![Seven of the ten default relays are down. Messages still pass through the three that are up, and two servers can also reach each other directly with a signed request.](diagrams/relays.svg)

Every organization posts to all 10 default relays, so losing most of them still leaves a path. Verified lists do not depend on relays at all.

Every registration lists at least one default relay, and organizations publish to the defaults plus any of their own. When another server wants an organization's private verified list, it asks that server directly over HTTPS with a signed NIP-98 note, so the vouch count still works when relays are down.

## Part 4: What if

### When things go wrong

**Adapts** means the network keeps working. **Isolated** means the bad copy is shut out.

| What happens | How the kernel handles it | Result |
|---|---|---|
| A relay ignores a deletion request | `directory` sends the deletion and then a newer "removed" entry one second later. Every relay keeps only the newest entry, so the old one disappears anyway. | Adapts |
| Someone floods a list with 5,000 organizations | `lists` keeps only the first 2,000. If a tag appears twice, the first copy wins, so a second copy cannot change the meaning. | Adapts |
| A copy edits a value in `params` | A test fails on purpose. If it ships anyway, other servers stop understanding it and it drops out of the network. | Isolated |
| 7 of the 10 default relays go down | Messages still pass through the other 3, and verified lists also travel by direct signed request. | Adapts |

## Reference

### The modules

| Module | What it does | Event kind |
|---|---|---|
| `params` | The fixed numbers and names everyone must agree on: event kinds, tags, size limits, the 10 default relays and the web paths servers call on each other. These never change; a new value means a new schema version. | all |
| `registration` | How an organization announces itself: its name, slug, website, API and relays, signed with its key. Also the checks every server runs before believing one. | 30779 |
| `proof` | Checks that an organization really owns the website it claims, by asking the site `/api/host_identity` and comparing the answer with the signed registration. Refuses private network addresses. | none |
| `lists` | The public list of organizations a server knows, and the private list of the ones it has verified. | 30003 |
| `nip98` | Lets one server prove to another who is calling, with a short-lived signed note instead of a password. | 27235 |
| `count` | Counts how many organizations vouch for another, so every server shows the same trust number. | none |
| `directory` | The maintainer's signed entry saying "this key is a MoreInLaw organization, reach it here". The phone app ignores entries the maintainer did not sign. | 30778 |
| `manifest` | Checks the papers a lawyer signs in the phone app to apply: an affidavit, an ID card and a selfie, encrypted. Never posted to a relay. | 4777 |
| `badge` | An organization's signed statement that a lawyer is verified with it. Can be active or revoked. | 30777 |
| `roster` | An organization's public list of its lawyers, paralegals and host staff. Clients are never on it. | 30000 |
| `calendar` | Busy and cancelled time blocks a lawyer publishes, with no client names or case details, plus the rules for which times are free. | 31922, 31923 |
| `api` | Everything the phone app calls on an organization's server: sign-in, lawyer verification, badges, branding, the lawyer list, availability and bookings. Paths, request and response shapes, and the checks behind them. | none |

### Rules for changing the kernel

Any change to what the kernel accepts or produces changes the protocol, even when it looks like a small cleanup. To make one:

1. Add a new schema version, and keep reading the old one.
2. Add test vectors for the new version. Leave the old vectors as they are, and keep them passing.
3. Raise the crate's minor version.

The values in `params` are frozen. A test fails if one is edited, so any change has to be made on purpose.
