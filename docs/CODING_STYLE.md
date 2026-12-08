# Rust coding style guide

This document describes a set of Rust style conventions. The goal is that
a new file or a new contribution stays indistinguishable from the rest of
the existing code.

Where this guide conflicts with `rustfmt`/`clippy`, the automated tools
always win on mechanical formatting (indentation, line width, etc.). This
guide covers what those tools don't decide: intentional blank lines, doc
comments, file organization, etc.

## Contents

- [1. Global](#1-global)
- [2. Tooling and lints](#2-tooling-and-lints)
- [3. Blank lines and layout](#3-blank-lines-and-layout)
- [4. Imports](#4-imports)
- [5. Module organization](#5-module-organization)
- [6. Builders](#6-builders)
- [7. Naming and derives](#7-naming-and-derives)
- [8. Documentation and comments](#8-documentation-and-comments)
- [9. Functions and general conventions](#9-functions-and-general-conventions)
- [10. Types](#10-types)
- [11. Traits and generics](#11-traits-and-generics)
- [12. Cargo features](#12-cargo-features)
- [13. Error handling](#13-error-handling)
- [14. Logging and tracing](#14-logging-and-tracing)
- [15. Serde](#15-serde)
- [16. Ownership, concurrency, performance](#16-ownership-concurrency-performance)
- [17. Tests](#17-tests)

---

## 1. Global

### Async runtime

- Libraries are runtime-agnostic (futures + traits), because the runtime is
  ideally an application choice.

---

## 2. Tooling and lints

### `rustfmt`

- Default `rustfmt`, no `rustfmt.toml`.
- Must be checked in CI with `cargo fmt --all --check`.

### `clippy`

- Must be run on CI with `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`.

### `unsafe` policy

- No unsafe code is allowed.
- Every crate must contains `#![forbid(unsafe_code)]`.
- In case of workspace, prefer the usage of `[workspace.lints]` (see
  `Lints declarations` section).

### `#[allow(...)]` policy

- `#[allow]` is forbidden.
- `#[expect(..., reason = "...")]` is allowed with a mandatory reason.

```rust
#[expect(clippy::too_many_arguments, reason = "valid reason")]
fn encode(/* ... */) {}
```

### Lints declarations

- Lints are declared in `[workspace.lints]`.
- Each crate inherits with `[lints] workspace = true`.

> **Why:** In a workspace, centralizing prevents each crate from drifting.

```toml
[workspace.lints.rust]
unsafe_code = "forbid"

# in each crate
[lints]
workspace = true
```

### CI tools

- Tests run with `cargo nextest run --workspace --all-features --locked`.
- Doc tests run with `cargo test --workspace --all-features --locked --doc`.
- `cargo semver-checks` verifies SemVer compatibility before publishing.
- `cargo machete` detects unused dependencies.
- `cargo audit` watches for known vulnerabilies.
- Documentation must be built with `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked`.

---

## 3. Blank lines and layout

### Global

- The presence of a "decoration" (a `///` doc comment, or an attribute
  such as `#[cfg(...)]`, `#[error(...)]`) above an item triggers a blank
  line after that item. A bare item, with no decoration, stays packed
  against its neighbors.

> **Why:** This is not "whitespace for whitespace’s sake": it gives breathing
room to what is documented or annotated, so each doc + item block reads as a
separate visual unit.

### Struct fields

- Struct fields without docs stay packed tightly. A `///` on a field
  means a blank line after that field, regardless of whether the following
  field has one too. Do not mix the two styles.

```rust
// no doc: packed
struct Foo {
    id: Uuid,
    name: String,
    value: u64,
}

// `///` on fields: a blank line after every field
pub struct Foo {
    /// Unique identifier.
    pub id: Uuid,

    /// Name of the entry.
    pub name: String,

    /// Value of the entry. 
    pub value: u64,
}
```

### Enum variants

- Bare variants are packed tightly
- Variants carrying `#[attr(...)]`, `///` or other attributes are separated
  by a blank line.

```rust
// bare variants: packed
pub enum Status {
    Active,
    Inactive,
    Degraded { consecutive_failures: u32 },
}

// attributes on each variant: blank line between each
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error("not found: {0}")]
    NotFound(String),
}
```

### Methods in an `impl` block

- Always a blank line between two methods, **regardless** of whether they
  have doc comments.

```rust
impl RetryPolicy {
    pub fn f_1(mut self, v: u64) -> Self {
        self.v1 = v;
        self
    }

    pub fn f_2(mut self, v: u32) -> Self {
        self.v2 = v;
        self
    }
}
```

### Comments inside function bodies

- A short `//` comment, in the imperative, introduces each logical step.
- A blank line separates the steps from each other.

```rust
// Try to get the client
let client = self.pool.get(&addr)?;

// Create the request
let request = build_request(payload);

// Send request and get response
let response = client.call(request).await?;
```

Some files spell this out explicitly with `// Step 1: …`, `// Step 2: …`.

A blank line also generally precedes the final `Ok(())` / return value
when it follows a multi-line block.

### Match arms

- Arms with a non-trivial `{ … }` body are separated by a blank line.
- Arms with a single-expression body (one line) stay packed.

```rust
match event {
    Event::Put(kv) => {
        let key = kv.key();
        registry.insert(key, kv.value());
    }

    Event::Delete(kv) => {
        registry.remove(kv.key());
    }

    Event::Idle => continue,
}
```

### Blank lines that never appear

- Never a blank line right after an opening `{` nor right before a closing `}`.
- `use` groups follow their own rule, independent of doc comments.

---

## 4. Imports

### Import groups and order

- Groups separated by a blank line, in a fixed order, alphabetical within
each group:

1. `std::*`
2. external crates (alphabetical)
3. sibling workspace crates (an internal `utils` crate, etc.) — optional group
4. local `crate::*`

```rust
use std::fmt::Display;
use std::hash::Hash;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use utils::net::tcp::test_connection;

use crate::error::Error;
```

### Granularity of `use` statements

- Items from the same module share one `use` with braces
  (`use serde::{Deserialize, Serialize};`).
- items from different modules are on separate lines (`use std::fmt::Display;`
  and `use std::hash::Hash;`).

> **Why:** Items of the same module are merged; items of different modules stay
> on separate lines, so `fmt` and `hash` from `std` are two lines.

### Full path instead of a `use`

- An isolated, one-off call to a function from a sibling crate can use its
full path without a dedicated `use` (`utils::uuid::new_v7()`); a repeated
usage gets its own `use`. This is a case-by-case call, not a strict rule.

### Glob imports?

- No glob imports (`*`), except a `prelude` and `use super::*` in tests.

> **Why:** Globs make name provenance opaque and break when a dependency adds an
> item.

---

## 5. Module organization

### Module layout

- Flat files by default.
- A `mod.rs` only when there is an actual subdirectory.

> **Why:** The modern style avoids ten editor tabs all named `mod.rs`.

```rust
src/net.rs        // flat file
src/net/tcp.rs

src/net/mod.rs    // only when a real subdirectory exists
```

### Order of declarations in `lib.rs` / `mod.rs`

- In `lib.rs`/`mod.rs`: unconditional `mod ...;` declarations first, then
  `pub use ...;` / `pub(crate) use ...;`, then one `cfg_if::cfg_if!` block
  per optional feature, grouping its `mod` and its `pub use`:

```rust
mod client;
mod error;

pub use client::Client;
pub use error::{Error, Result};

cfg_if::cfg_if! {
    if #[cfg(feature = "tls")] {
        mod tls;
        pub use tls::TlsConfig;
    }
}
```

### `cfg_if!` or plain `#[cfg]`

- Plain `#[cfg(feature = "...")]`, without `cfg_if!`, when it's a single
  isolated item (a config field, an error variant) rather than a module +
  re-export pair.

### Visibility conventions

- Visibility: types internal to a module (e.g. an internal `Entry` or
  `State` struct) are never `pub`. A helper shared across several
  submodules but not exposed in the crate's public API goes through
  `pub(crate) use` at the `mod.rs` level, even if the type itself is `pub`
  within its own file.

> **Why:** Every `pub` in a lib is a SemVer promise; `pub(crate)` keeps
> refactoring free.

### Re-exports and prelude

- No `prelude`. `pub use` re-exports flatten the API at the crate root.

> **Why:** A prelude flattens the API but encourages globs; reserve it for
> extension traits and ubiquitous types.

### Order inside a file and inside an `impl`

- File: imports, constants, types, `impl`, traits, free functions, `mod tests`.
- Inside an `impl`: constructors, accessors, mutating methods, private methods.

---

## 6. Builders

### Builder variants

- **Separate builder** (`XxxBuilder` + `Xxx::builder()`) when `build()` needs
  to validate invariants and return a `Result<Xxx>` — e.g. a builder that
  rejects an empty `name`.
- **Self-hosted builder** (the type itself exposes `new()` + fluent setters
  that consume and return `Self`) when there's nothing to validate — e.g.
  `Config::new().port(8080).timeout_ms(500)`. This is the common case for
  simple configuration/option types.

```rust
// separate builder: validation, returns Result<X>
X::builder().name("a").build()?;

// self-hosted builder: nothing to validate
Config::new().port(8080).timeout_ms(500)
```

### Setter naming

- Inside a builder, setters are named exactly like the field they modify, never
  with a `with_`/`set_` prefix (`.port(...)`, `.timeout_ms(...)`). Outside
  builders, naming is free.

---

## 7. Naming and derives

### Case conventions

- Types and traits: `PascalCase`. Functions, variables, modules: `snake_case`.
  Constants: `SCREAMING_SNAKE_CASE`.

### Order of `#[derive(...)]`

- The `#[derive(...)]` order is fixed and repeated verbatim: common Rust traits
  first, in alphabetical order, then traits from external crates (serde, ...)
  whose relative order does not matter.

```rust
#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
```

### Getter style

- No `get_` prefix: `name()`, `name_mut()`. `get` is reserved for fallible
  keyed or indexed access.

> **Why:** The std convention (`len()`, `name()`) avoids a `get_` prefix.

### Naming of constructors and conversions

- Constructors: `new`, `try_new`, `with_*`, `from_*`. Conversions: `as_*` (free
  view), `to_*` (costly), `into_*` (consuming).

```rust
Foo::new(..)          // main infallible constructor
Foo::try_new(..)      // fallible constructor
Foo::with_capacity(n) // parameterized variant
Foo::from_parts(..)   // from components
foo.as_x() / to_x() / into_x()  // free view / costly copy / consuming
```

### Names of type parameters and lifetimes

- Type parameters are always descriptive.

```rust
❌ struct User<T>;
✅ struct User<UserId>;
```

### Units in names

- A bare numeric field that carries a unit has a unit suffix (`timeout_ms`,
  `size_bytes`). Where a typed unit exists (`Duration`), use it with no suffix.

> **Why:** Your guide already uses `timeout_ms` and `delay_ms`: this makes the
> habit a rule.

```rust
timeout_ms: u64,
max_size_bytes: usize,
ttl: Duration,   // preferred when a typed unit exists
```

### Boolean names

- Booleans read as questions: `is_`, `has_`, `can_`, `should_` for methods and
  fields.

### Acronyms in identifiers?

- Acronyms are treated as words: `HttpClient`, `Uuid`, `TlsConfig`, not
  `HTTPClient`.

---

## 8. Documentation and comments

### What gets documented

- Every `pub` item is documented- **Always documented**: public structs, public
  enums and their variants, public fields (especially once the struct already
  has at least one documented field — see §1), public traits and their methods,
  non-trivial public functions.
- They must carry a runnable `# Examples`.

### What is never documented

- **Never documented**: trivial impls of `Display::fmt`, `FromStr::from_str`
  and other std traits on simple wrappers — their behavior is obvious from the
  signature.

### Style of the first doc line

- The first line is one short sentence in the third person ("Returns the
  length."). Details follow after a blank line.

### Comments in code

- Comments explain why (constraint, choice, trap), never what the code already
  says.

---

## 9. Functions and general conventions

### How long can a function be

- `clippy::too_many_lines` and `clippy::cognitive_complexity` are enabled.

> **Why:** Splitting long functions keeps each one nameable.

### Dead or pending code

- Dead or pending code is not deleted but left visible with a `// TODO: ...`
  marker until it is clearly safe to delete.

> **Why:** Leaving code commented out keeps it visible but it accumulates;
> version control already remembers it.

### Reusing small helpers

- A small internal helper is reused through composition rather than duplicated
  across similar implementations — e.g. a shared formatting helper used by
  several `Display` implementations to align key/value pairs, instead of
  reimplementing the same alignment logic in each one.

---

## 10. Types

### Newtypes

- Identifiers, units and validated values are newtypes.

> **Why:** A newtype prevents mixing two `u64` of different meaning and carries invariants.

```rust
pub struct UserId(u64);
pub struct Meters(f64);

fn move_to(user: UserId, dist: Meters) {
    /* arguments cannot be swapped */
}
```

### `bool` parameters

- A `bool` parameter becomes an enum when its meaning is not obvious at the
  call site.

> **Why:** `f(true, false)` is unreadable at the call site.

```rust
fn open(path: &Path, create: bool, truncate: bool) {} // avoid

enum Create {
    Yes,
    No
}

fn open(path: &Path, create: Create) {}
```

### `#[non_exhaustive]`

- Never use `#[non_exhaustive]` because adding a new field in a struct or enum
  will fall in the default handler in user's code and thus will be only visible
  at run time. We prefer force the detection of not handled cases at compile
  time.

### Weak types: structured `String`, tuples, `Option<Option<T>>`

- No `String` for structured data (URL, path, duration).
- No tuples of more than 2 elements in public APIs.
- No `Option<Option<T>>`.

---

## 11. Traits and generics

### Bounds: inline or `where`

- Always use `where` to be consistent. It's more readable when many generics.
- Order: crate traits, std, then markers (`Send`, `Sync`, `'static`).

```rust
fn process<T, U>(t: T) -> U
where
    T: Clone + Debug + Send + 'static,
    U: From<T>,
{
    todo!()
}
```

### Type-level constants: associated const or method

- Type-level constants are associated consts, not methods.

```rust
✅ trait Codec {
    const ID: u8;
    const NAME: &'static str;
}

❌ trait Codec {
    fn id() -> u8;
    fn name() -> &'static str;
}
```

### Collection arguments

- `&[T]` by default.
- `impl IntoIterator<Item = T>` to consume.
- Never `&Vec<T>`.

---

## 12. Cargo features

### Additivity of features

- Features are strictly additive: enabling a feature never removes API and
  never changes existing behavior. No mutually exclusive features.

> **Why:** Cargo unifies features across the whole graph: contradictory
> features break everything.

### Contents of `default`

- `default` is minimal (`std` if needed); everything else is opt-in.

> **Why:** Disabling `default-features` must remain possible for size-conscious
> users.

```toml
[features]
default = ["std"]
std = ["alloc"]
alloc = []
```

### `default-features = false` on dependencies

- Every dependency is declared with `default-features = false`, then the needed
  features are listed.

```rust
serde = { version = "1", default-features = false, features = ["derive"] }
```

### `[workspace.dependencies]`

- Shared versions and features are centralized in `[workspace.dependencies]`.

```toml
[workspace.dependencies]
serde = { version = "1", default-features = false }

# in a crate
serde = { workspace = true, features = ["derive"] }
```

---

## 13. Error handling

### Skeleton of an error module

- Each crate/module has its own error module with this skeleton.
- A `pub type Result<T> = std::result::Result<T, Error>;` alias and a
  `#[derive(Debug, Error)] pub enum Error`.

```rust
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error("not found: {0}")]
    NotFound(String),
}
```

### Order and spacing of error variants

- Variants sorted alphabetically, separated by a blank line (§1).

### `transparent` or an explicit message

- `#[error(transparent)]` + `#[from]` for anything that's a plain pass-through
  of an external error.
- `#[error("message {0}")]` with an explicit message for domain errors.
- A conditional variant carries its `#[cfg(feature = "...")]` right above
  `#[error(...)]`.

### `unwrap`, `expect`, `panic!`

- `unwrap`, `expect` and `panic!` are forbidden outside tests and examples.
- Invariants go through a justified `unreachable!`.

### `Box<dyn Error>` in a library

- Libraries must expose concrete error types.

---





TODO

## 14. Logging and tracing

### Logging facade?

- Use `tracing` for all logging, events and spans.

> **Why:** `tracing` covers structured events, spans and async context; `log` is simpler and universal.

### Who configures the subscriber?

- Libraries only emit events; only binaries install a subscriber or logger.

### Level semantics?

- `error`: operation failed and nobody above handles it. `warn`: degraded but continuing. `info`: lifecycle events. `debug`: developer diagnostics. `trace`: very verbose, per-item detail.

### Structured fields or interpolated messages?

- Context goes into structured fields, not into the message string; the message is a short constant phrase.

```rust
tracing::info!(user_id = %id, attempt, "login failed");   // structured
tracing::info!("login failed for {id} on attempt {attempt}"); // avoid
```

### Log message style?

- Messages are short, lowercase, with no trailing period.

### Spans and `#[instrument]`?

- `#[instrument]` on public async entry points and I/O boundaries; large or sensitive arguments are listed in `skip`.

```rust
#[tracing::instrument(skip(self, payload), err)]
async fn handle(&self, payload: Bytes) -> Result<()> { /* ... */ }
```

### Logging versus returning errors?

- An error is either returned or logged, never both; the layer that finally handles it logs it once.

### Secrets in logs?

- Secrets and personal data are never logged; types holding them implement a redacting `Debug`.

```rust
impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("ApiKey(***)") }
}
```

## 15. Serde

### Serde behind a feature?

- `serde` is an optional feature; derives are applied with `cfg_attr(feature = "serde", derive(...))`.

```rust
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Config { /* ... */ }
```

### Naming on the wire?

- Every serialized type declares `#[serde(rename_all = "...")]` explicitly; no per-field `rename` except for legacy names.

```rust
#[serde(rename_all = "snake_case")]
```

### New fields and compatibility?

- A field added to an existing serialized type is optional and carries `#[serde(default)]`, so older payloads keep deserializing.

```rust
#[serde(default)]
pub max_retries: u32,
```

### Unknown fields?

- `#[serde(deny_unknown_fields)]` on configuration files to catch typos; never on wire or storage types, to stay forward-compatible.

### Enum representation?

- Enums use an explicit tag (`tag = "type"`); `#[serde(untagged)]` is avoided because errors become opaque.

```rust
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event { Put { key: String }, Delete { key: String } }
```

### Validation while deserializing?

- Types with invariants deserialize through `#[serde(try_from = "Raw")]`, so an invalid value can never be constructed.

```rust
#[derive(Deserialize)]
#[serde(try_from = "RawPort")]
pub struct Port(u16);
```

### `Option` and defaults on output?

- Optional fields use `#[serde(skip_serializing_if = "Option::is_none")]`.

## 16. Ownership, concurrency, performance

### Tolerance for `clone()`?

- `clone()` is tolerated, with a comment when it is costly but intended.

### `Arc<Mutex<_>>`?

- Prefer channels and actors; `Arc<Mutex<_>>` as a last resort.

### `std::sync` or `parking_lot`?

- `std::sync` (poisoning is handled, no dependency).

### `Send + Sync + 'static` on public types?

- Bounds are required only where needed; a compile test checks `Send`/`Sync` of public types.

> **Why:** Requiring these by default limits usage (references, `Rc`); not offering them blocks multithreaded use.

### `#[inline]`?

- `#[inline]` only on small functions called from other crates; the rest is left to the compiler.

### Locks and `.await`?

- No `std::sync::Mutex` held across an `.await`; cancellation safety is documented for `select!`.

```rust
let guard = self.state.lock().unwrap();
do_io().await;           // avoid: guard held across an await
```

### Iterators or `for` loops?

- Iterator chains by default, at most 4 adapters; `for` when there are side effects.

## 17. Tests

### Test layout?

- Unit tests in the file’s `#[cfg(test)] mod tests`; integration tests in `tests/`.

### Test naming?

- `parses_valid_header`, no `test_` prefix.
