# Instructions for AI Coding Agents

This document defines the rules, context, and standards for AI agents
contributing to the `bootroot` project (Rust Edition). Read this carefully
before generating code.

<!-- BEGIN shared:workflow -->
## Branching and pushing

- NEVER push directly to `main`. Always create a new branch before
  pushing.
- Branch names must follow the format `<github-username>/issue-#` (e.g.,
  `alice/issue-42`). If there is no related issue, ask the user how to
  proceed before creating the branch.
- The sole exception is a branch carrying an update to the shared blocks
  below, which needs no issue. CI opens it as
  `shared-instructions/<release>`; a maintainer running the fan-out by
  hand opens it as `<github-username>/instructions-<release>`.

## GitHub issues and PRs

- Do NOT hard-wrap lines in issue or PR body text. GitHub renders
  Markdown, so manual line breaks hurt readability. (This applies to the
  body text only — commit messages still wrap at 72.)
- Issues and PRs share ONE number namespace, so `gh issue edit N` and
  `gh issue view N` can silently operate on PR #N when N is a PR. Before
  ANY `gh` write (edit, close, comment), confirm the target's type and
  identity with a read first: `gh issue view N --json
  number,title,state,url`, and check `/pull/` vs `/issues/` in the URL.
- Never act on failed or garbled command output. Re-verify every create
  and edit with a structured `--json` re-query before reporting success.
- A body that was overwritten is recoverable: GitHub keeps every prior
  version, and `gh api graphql` reads them out of
  `userContentEdits(first: N) { nodes { editedAt editor { login } diff } }`
  on the issue or pull request. Restore the one you want with
  `--body-file`. Do NOT retype it from memory — a body that reads like
  the original and is not is worse than the empty one it replaced.

## Referring to other issues and PRs

- Any reference GitHub recognizes as an issue or PR posts an entry on
  that issue's or PR's timeline: a bare `#N`, `GH-N`, `owner/repo#N`,
  its URL (a link to one of its comments or a URL with a query
  included), and a Markdown or HTML link to that URL alike. Editing the
  text or deleting the comment afterwards does not remove the entry, so
  choose the form before you post.
- Ask one question of every reference: once the other side sees it,
  does it give them something to do or something to avoid?
  - **Yes: link it.** Use `#N` within the repository and `owner/repo#N`
    across repositories. This covers closes, part of, depends on or
    blocks, follow-up of, taking over part of its work, parent or
    child, and supersedes or duplicates. On a pull request, the
    narrower bullet below applies. An issue that takes over part of
    another's work links it: when AgentCoop's verification finds
    work missing from an issue, it looks for an owner only among that
    issue's open siblings and the issues of its repository that
    mention it.
  - **No: use a form that posts no entry.** A PR as its
    `https://github.com/owner/repo/pull/N/files` URL; a commit as its
    SHA and title; a range of commits as one
    `https://github.com/owner/repo/compare/A...B` URL; an issue as its
    full URL in a code span,
    `` `https://github.com/owner/repo/issues/N` ``. Never a bare
    `` `#N` `` in a code span: it names no repository. Describe what
    must be left alone by what it is ("every other open PR based on
    `main`"), not by listing numbers. If you find yourself returning to
    the target as you work, your work relies on it, and the answer is
    yes.
- Quoting text with `>` posts entries again for every reference in it,
  and a `<details>` block does not stop them. Put pasted logs and
  command output in a fenced code block, where references post none.
- Anywhere on a pull request (its body, a comment, a review, an inline
  review comment), link an issue of the same repository only if the
  pull request delivers it, and then as `Closes #N` or `Part of #N` in
  the body, never in a code span. AgentCoop's verification takes every
  merged pull request that mentions an issue anywhere as a candidate,
  and an agent judges from its title and body whether it delivered that
  issue; a `Part of #N` link is the only trace a partial delivery
  leaves. State any other relationship in the issue.
- Leave the references in the sections AgentCoop writes as they are:
  `## Children`, `## Dependencies` and `## Execution order` in the
  issues it files, and `## Implementation deviations`, between its HTML
  comment markers, in any issue it implements. It reads some of them
  back, and its verification walks the entries they post.

## Markdown lint configuration

- The repository-root `.markdownlint-cli2.yaml` carries `globs`,
  `ignores`, and `MD024: siblings_only`. No other rule configuration
  belongs there, and no rule is disabled there.
- Configure or disable any other rule at the narrowest scope that
  works, choosing in this order: the line, then the file, then the
  directory. Use `markdownlint-disable-next-line` for one line,
  `markdownlint-disable-file` for one file, and a
  `.markdownlint-cli2.yaml` beside the files for one directory.
- A directory config named `.markdownlint-cli2.yaml` merges with the
  root config; one named `.markdownlint.yaml` replaces it wholesale.
  Use the former.
- Scope narrowly because a global entry outlives its reason. It
  silences the file that needed it and every file added afterwards
  that should have tripped the rule, and nothing in the config records
  which was which.

## Shared instruction blocks

- The regions between `<!-- BEGIN shared:... -->` and
  `<!-- END shared:... -->` in this file are generated from a shared
  source. Do NOT edit them here. Change the wording upstream and cut a
  release there; it arrives as a pull request against this repository.
  An edit made here is overwritten by the next one of those, and turns
  the drift check red until it lands.
- `.agent-instructions.toml` records which release those regions came
  from and which blocks this repository carries. It is source, not tool
  output: the drift check reads it, the apply rewrites it, and nothing
  generates it from anything else. Never add it to `.gitignore`, and
  never untrack it — a repository whose pin cannot be read fails the
  check outright rather than being read as carrying no blocks.

## Attribution

- Do NOT add `Co-Authored-By` lines naming an AI (`Claude`, `Codex`,
  `Gemini`, or any similar name) to commit messages.
- Do NOT add "Generated with Claude Code", "Generated with Codex",
  "Generated with Gemini", or any similar AI attribution to PR
  descriptions or issue comments.
<!-- END shared:workflow -->

<!-- BEGIN shared:commit-messages -->
## Commit messages

- Pull requests are squash-merged, and a pull request's title becomes
  the title of its squash commit. So the title follows Conventional
  Commits 1.0.0: `<type>[(<scope>)][!]: <description>`.
- `<type>` is one of `feat`, `fix`, `docs`, `style`, `refactor`,
  `perf`, `test`, `build`, `ci`, `chore`, or `revert`. A dependency
  update is `chore(deps)`.
- A breaking change puts `!` before the colon, as in
  `feat(api)!: drop the v1 endpoints`. A `BREAKING CHANGE:` footer
  alone is not enough: merge checks and reviewers read only the title.
  A breaking change that alters only a wire or stored format takes `!`
  too, even though no API compatibility check detects it.
- The description is English and imperative, starts with a lowercase
  letter, and has no trailing period and no issue or PR number. The
  merge appends the pull request's number to it, as `(#N)`.
- Write the description as a line a user of the release would read:
  what changed for them, not how the code got there.
- The pull request body carries `Closes #N`, or `Part of #N` when the
  pull request delivers part of the issue; `Closes #N` closes the issue
  at merge. The pull request body does not become the squash commit's
  body: the merge takes the body of the commit message an AgentCoop run
  suggested on the pull request, else the body of the pull request's
  only commit, else no body. A `## Changelog` section in the pull
  request body, where the Changelog rules call for one, is appended
  after it.
- Body: wrap at 72 characters, free-form, explain *why* not *what*.
- Separate title and body with a blank line.
- Do NOT rely on literal `\n` escapes for a commit body — they land in
  the subject line as characters, and git reports success. Use a real
  multiline string, or `git commit -F` with a file or heredoc.
- Reference issues in the body, not the title, and only the issue the
  commit delivers: `Closes #N` to close it, or `Part of #N` when the
  commit addresses part of it. Every new version of the commit you
  push, after an amend or a rebase, posts another entry on the timeline
  of each issue it names.
<!-- END shared:commit-messages -->

<!-- BEGIN shared:agentcoop -->
## AgentCoop

AgentCoop is the AI agent orchestration system this organization runs
over its GitHub issues, so its vocabulary turns up in issue bodies and
pull request comments here — and an agent working in this repository
may itself be running inside it.

- Two agents do the work. The **author** (Agent A) produces, the
  **reviewer** (Agent B) reviews independently, and the two converge
  through structured feedback; a deadlock escalates to a human rather
  than resolving silently. They are usually different models.
- **Implementation** turns one issue into a pull request with green CI.
  The author implements it in a dedicated worktree, self-checks, opens
  the pull request, and drives CI to green; the reviewer then reviews
  the pushed branch and the two iterate in the pull request's comment
  thread, tagged `[Author Round N]` and `[Reviewer Round N]`, until it
  is approved.
- **Design** shapes work into issues: an RFC file becomes an umbrella
  issue over a sub-issue tree, or a single issue is refined — and split
  only when one pull request cannot cover it.
- **Verification** holds a completed issue against the diffs that closed
  it and files follow-up sub-issues for whatever it did not deliver.
- The issue is the contract, and the only input a run is given. A human
  writes that seed and merges the result; AgentCoop invents no
  requirement and asks no clarifying question along the way.
<!-- END shared:agentcoop -->

<!-- BEGIN shared:rust -->
## Coding standards (Rust)

### Errors and panics

- **Error types**: Use `thiserror` where a caller needs to match on the
  error kind, `anyhow` otherwise. Application and library are the usual
  shorthand for that split, not the rule itself: a binary whose layers
  pick a recovery strategy from the error still needs typed errors, and
  a library reaching an application boundary may use `anyhow`.
- **Context**: Attach context to every fallible call that crosses a
  meaningful boundary: `.with_context(|| format!("reading config from
  {path}"))`. State what was being attempted and on which concrete target
  (path, host, service name). Start lowercase, no trailing period, and do
  not repeat what an outer layer will already say.
- **No `unwrap()`**: Do not use `unwrap()` in production code. Usage in
  tests is permitted.
- **`expect("reason")`**: Use when you are certain a panic will NOT occur.
  The message must explain *why* the condition is invariant. Never
  `expect()` on a value derived from network input, file contents, or
  configuration — those are recoverable errors, not invariants.
- **`panic!("reason")`**: Use when you intentionally need to crash the
  program to alert the user of a critical, unrecoverable state.
- **Indexed access**: Prefer methods that return `Option`/`Result`
  (`.get()`, `.first()`, `.next()`) over `[]` on `&[T]`, `Vec<T>`, and
  arrays. Indexing is acceptable only when the bound is established
  immediately above the access and is locally obvious to a reader.
  Indexing a `HashMap`/`BTreeMap` with `[]` is never acceptable.

### Types and conversions

- **Prefer `enum` over `String`** whenever a finite set of values is
  expected.
- **Type casting (`as`)**: `as` checks nothing and reports nothing. Use
  the checked form wherever one exists. Two directions have none, and
  there `as` is a decision to be stated, not a reflex.
  - **Integer to integer, lossless**: use `From` — `u64::from(value)`,
    not `value as u64`. The compiler enforces the losslessness: change
    the types so the conversion no longer fits and the impl is gone and
    the build fails, where `as` would silently start truncating.
  - **Integer to integer, otherwise**: use `TryFrom`/`try_into()` and
    propagate the `TryFromIntError`.
  - **Float to integer**: no `TryFrom` exists, and `as` saturates and
    maps `NaN` to 0. Check the value is finite and in range yourself,
    or use `num-traits`' `ToPrimitive` (`to_u32()`, ...) in a crate
    that already depends on it — subject to the dependency rule below,
    since an explicit check needs nothing. Either way, decide about the
    fraction: `ToPrimitive` rejects `NaN` and out-of-range, then
    truncates toward zero, so `(-0.9_f64).to_u32()` is `Some(0)`. Where
    the value was supposed to be integral, handling the `None` is not
    enough — test `fract() == 0.0` too.
  - **Integer to float**: `From` where it exists (`f64::from(x: u32)`)
    — exactly the conversions that cannot lose anything. Past them
    nothing checks: `u64 as f64` rounds above 2^53, and `f32` stops
    being exact above 2^24. Nor does `ToPrimitive` here — `to_f64()`
    and `to_f32()` are `Some(x as _)`, leaving a `None` arm that can
    never run. Use `as` after deciding rounding is acceptable across
    the value's real range, and record why where that is not obvious.
  - **Float to float**: `f64::from(x: f32)` widens exactly. Narrowing
    has no checked form — `f64 as f32` rounds to nearest, so a value
    just past `f32::MAX` lands back on it, and only one large enough to
    overflow becomes infinity. Neither is an error. Same rule: a
    decision, never a default.
  - `num-traits` is also the right tool for code generic over numeric
    types. Use `num-derive` only to derive its `FromPrimitive` and
    `ToPrimitive` on simple enums or newtypes; it is not std's
    `TryFrom`, which an enum rejecting an unknown discriminant still
    needs.

### Ownership and performance

- **Minimizing `clone`**: Avoid unnecessary `clone()` or similar methods
  (e.g., `to_string()`, `to_owned()`). Performance-critical code must not
  harbour hidden copies.
  - **Prefer references and slices**: Use `&str` over `String` and `&[T]`
    over `Vec<T>` for function parameters and struct field getters. This
    avoids copies and increases compatibility via deref coercion.
  - **Defer cloning**: When cloning is unavoidable, call it at the latest
    possible stage to minimise the scope of copied data and to make the
    necessity visible.
  - **Use clone-avoiding idioms**: Prefer `Iterator::cloned()`,
    `Option::cloned()`, and `Option::as_deref()` over explicit
    `.map(Clone::clone)` or manual unwrap-and-clone patterns.
- **Sorting**: Prefer `sort_unstable`, `sort_unstable_by`, and
  `sort_unstable_by_key` over their stable counterparts. The unstable
  variants are faster and allocate no extra memory. Use stable `sort` only
  when equal elements must preserve their original relative order, and
  `sort_by_cached_key` when the key is expensive to compute.

### Async

Where the crate has async code:

- Use the `tokio` runtime. Avoid blocking operations in async contexts.
- **No orphan tasks**: Do not discard the `JoinHandle` returned by
  `tokio::spawn`. Hold it, or use a `JoinSet`, and cancel outstanding
  tasks on shutdown. A dropped handle turns a task failure into silence.
  - Dropping a `JoinSet` aborts its async tasks at whichever `.await`
    point each has reached. Locals are dropped, so `Drop` runs and an
    RAII guard still releases; what is lost is the rest of the body,
    which is everything that had to be awaited — a flush, a commit, a
    goodbye frame — along with the task's result. None of it reaches a
    `spawn_blocking` task: abort may prevent one that has not started,
    and cannot stop one that has, so a blocking task needs its own way
    of being told to stop. Where shutdown must be graceful, signal the
    tasks — a cancellation token, a closed channel — and `join_next`
    until the set drains. Do not let the set's `Drop` be the shutdown.
- **No locks across `.await`**: Never hold a `std::sync::Mutex`/`RwLock`
  guard across an `.await` point (`clippy::await_holding_lock`). Use
  `tokio::sync` primitives, or scope the guard so it is dropped first.
- **Cancellation safety**: Every branch of `tokio::select!` must be
  cancel-safe. Where a future is not, spawning it and selecting on the
  handle is not by itself the fix: a losing branch drops the handle,
  the task detaches, and it keeps running unobserved — exactly the
  orphan the rule above forbids. Spawn it once into a `JoinSet` or a
  field the loop owns, select on that, and join or abort it at
  shutdown.

### `unsafe`

- Do not introduce new `unsafe`. If FFI or a platform call makes it
  unavoidable, keep the block as small as possible and precede it with a
  `// SAFETY:` comment stating the invariant that makes it sound.
- Note that in edition 2024 `std::env::set_var`/`remove_var` are `unsafe`;
  the `SAFETY` comment must justify why no other thread can be reading the
  environment at that point.

### Files and I/O

- **Atomic writes**: Write state, config, and other files that another
  process may read atomically — write to a temporary file in the same
  directory, then `fs::rename`. Never truncate-and-write in place.
  - The temporary file is created with the permissions the finished
    file needs, by the rule below. `rename` puts the temporary file's
    inode in place, so the destination ends up with whatever mode the
    temporary had and not the mode of the file it replaced. Which
    mode that is depends on how the temporary was made — `OpenOptions`
    leaves it to the umask, `tempfile` defaults to `0o600` — and
    neither is a decision anyone made about this file. The write meant
    to preserve the file is what changes it.
  - Atomic replacement is not durability. The rename either happens or
    does not, but neither it nor the bytes before it are on disk until
    they are flushed. Where the file has to survive a crash or a power
    loss — anything the program reads back to resume from — `sync_all`
    the temporary file before the rename, then open the containing
    directory and `sync_all` that too. This costs a disk round trip
    each time, so it is a decision per file rather than a default:
    where a write takes it, say in a comment what is being protected.
- **Restrictive permissions at creation**: A file holding a secret gets
  its final permissions as it is created, never afterwards —
  `set_permissions` once the bytes are on disk leaves a window in which
  the file is world-readable. On Unix that is
  `OpenOptions::new().mode(0o600)`, from
  `std::os::unix::fs::OpenOptionsExt`. These crates target Unix; if one
  ever ships elsewhere, the equivalent has to exist before the first
  byte is written.

### Output and logging

- Reserve `stdout` for output the user asked for. All diagnostics,
  progress, and debugging go through `tracing`.

### Secrets

- Do not carry a secret (token, password, private key material) as a
  bare `String`. Wrap it in a newtype whose hand-written `Debug` prints
  `<redacted>`, so a `#[derive(Debug)]` on an enclosing struct cannot
  leak it.
- Never interpolate a secret into a `tracing` event, an error message,
  or a `Display` implementation.
- A secret read from a file or an environment variable is still a
  secret. Wrap it at the boundary where it enters the program, not
  wherever it is eventually used.

### Certificate verification

Where the crate verifies certificates:

- Verification is never disabled or weakened to make something work. If
  a handshake or a chain check fails, fix the trust anchors, the SANs,
  or the clock. There is no temporary exception here — only permanent
  ones that were introduced temporarily.
- All verification lives in one dedicated module per crate, named in the
  repository-specific section below, whether it reaches for a library's
  escape hatch (`rustls`'s `dangerous()`, a hand-written
  `ServerCertVerifier` or `ClientCertVerifier`) or drives a verifier
  directly (`webpki`'s `EndEntityCert`). Do not verify anywhere else,
  and do not add a new path without a design decision recorded in the
  pull request.
- Never widen what is accepted — algorithms, key usages, name
  constraints, validity windows — to make one certificate pass. Widening
  admits every other certificate that fits the new opening, not only the
  one in front of you.

### TLS key exchange

Where the crate opens or accepts TLS connections:

- Connections between our own components use TLS 1.3 and only the hybrid
  key-exchange group X25519MLKEM768. Do not use pure ML-KEM. This set —
  TLS 1.3, X25519MLKEM768 as the only group offered or accepted, and the
  library's TLS 1.3 cipher suites — is the default profile.
- Servers accept only X25519MLKEM768. Clients connecting to our own
  components offer only X25519MLKEM768. A client connecting to an
  external service follows the external-connection rules below.
- A server, a client connecting to our own components, or an external
  client on the default profile must explicitly set its groups: the
  library's default list includes classical groups.
  The `rustls` feature `prefer-post-quantum` only reorders the groups and
  keeps the classical ones; it does not satisfy this rule.
- New code uses `aws-lc-rs` as the `rustls` crypto provider, never
  `ring`'s `rustls` provider. This restriction is on the `rustls` provider
  only.
- Set the key-exchange groups, TLS version and cipher suites in one
  place, named in the repository's own `TLS key exchange settings`
  section. An external client on the default profile takes them from
  that same place; there is no second definition. Outside that place,
  code must not name a key-exchange group; tests are the exception.
- Tests for a server, a client connecting to our own components, or an
  external client on the default profile check the negotiated group and
  check that a peer offering only X25519 is rejected. An external client
  on library defaults is tested to still negotiate with a peer that
  accepts only X25519. A customer-configured connection is tested with
  `allow_classical_key_exchange` off, where it fails against a peer that
  accepts only X25519 and the failure names the setting, and on, where
  it succeeds. The failure causes below are tested where the client
  reports them, including an SMTP server on a port other than 465 that
  does not offer STARTTLS: nothing is sent, and the failure is cause 4.
  These tests use local test servers only, never a live external host.
- Split a configuration used for both our own components and an external
  service into two configurations: internal and external. External
  connections whose profiles differ and that share one client
  configuration choose the profile per request, or split the
  configuration.
- Classify configurations by the roots they trust. A configuration that
  trusts our CA bundle or an anchor we received is internal. One that
  trusts only public roots (the library's bundled public roots, such as
  `webpki` roots, or the OS trust store) is external. One that trusts both
  our CA bundle or a received anchor and public roots is internal: like
  every internal client, it uses TLS 1.3 and offers only X25519MLKEM768.
  A CA that an operator supplies for a customer-configured endpoint is
  not an anchor we received: a configuration that trusts it is external.
- An internal client whose key-exchange groups cannot be set stays as it
  is when its server accepts only X25519MLKEM768: the handshake can then
  only negotiate that group. An external client whose key-exchange
  groups cannot be set stays as it is too. List either client and the
  reason under the remaining exceptions in the repository's own
  `TLS key exchange settings` section.
- If that section does not exist yet, the first pull request that needs
  it to name the one place, list an external client or list an exception
  adds it.

For a client toward a service outside our own components:

- A fixed peer is a connection to a host written in the code. If every
  host the connection reaches, redirects followed, accepts a hybrid-only
  handshake, the connection uses the default profile only, with no
  classical fallback. A host accepts a hybrid-only handshake when a
  TLS 1.3 handshake in which the client offers only X25519MLKEM768
  completes, with the certificate and the host name verified.
- If any one of those hosts refuses, that connection alone uses the
  library defaults: hybrid offered first, classical fallback, the
  library's TLS versions. The repository's own section records the
  refused host and the date it was checked. The verdict is made per
  connection, such as one feed or one source, not per client object or
  per service: two hosts of one provider can differ. A library-default
  connection that negotiates a classical group has not failed and shows
  nothing to the user; the repository's section is where it is known.
- A fixed connection on the default profile whose peer later starts
  refusing fails, and the failure is shown as the failure rule below
  says. The fallback does not come back by itself, and fixed peers get
  no operator switch. Restoring the fallback, or moving a
  library-default connection to the default profile once all its hosts
  accept, is a pull request that also changes the verdict in the
  repository's section.
- A customer-configured endpoint, one whose address an operator
  chooses, uses the default profile by default, even when its peer
  accepts hybrid today: the customer chooses and changes the peer, and a
  TLS-inspection device or relay in between can refuse. An operator may
  allow classical key exchange per connection; that connection alone
  then uses the library defaults, still offering hybrid first. Off is
  the default. The name is the same everywhere: the setting
  `allow_classical_key_exchange`, the environment variable
  `<PREFIX>_ALLOW_CLASSICAL_KEY_EXCHANGE`, the command-line flag
  `--<prefix>-allow-classical-key-exchange`, and the label
  "Allow classical key exchange" on a settings screen. The setting sits
  beside the connection's other settings and is set and changed the same
  way as they are; a connection with it on shows it wherever its
  settings are shown. Code keeps no list of providers known to accept
  hybrid.
- SMTP to a customer's mail server requires STARTTLS on every port
  other than 465, which uses implicit TLS. If the server does not offer
  STARTTLS or refuses the command, the mail is not sent and the failure
  is cause 4 below. There is no option to send without TLS. The
  upgraded session follows the customer-configured rule above; a
  handshake that fails after the upgrade is cause 1 or 2.
- Connection and TLS failures of every external connection,
  library-default ones included, reach the place where the feature shows
  its result or status, not only a log line. An action a user starts,
  such as a connection test, a fetch-now button, an invitation mail, an
  analysis request or a CLI command, carries the failure in its response
  or output. A periodic job, such as a feed refresh, an export or a
  download, keeps the time of its last failure, the peer host and the
  cause on that feature's status until the next success. Only where
  a feature has no result or status a user sees is the log line that
  place; the line then names the cause, and the repository's section
  names that connection. HTTP status errors and errors in response
  content stay as they are shown today. Tell four causes apart:
  - Cause 1: the TCP connection succeeded but the TLS handshake did not
    complete, and not because of the certificate: a `handshake_failure`
    or `protocol_version` alert, no common group, or the connection
    closed or reset during the handshake, which is how some servers
    refuse. The message reads "TLS handshake failed: the peer may not
    accept TLS 1.3 and the post-quantum key exchange X25519MLKEM768";
    for a customer-configured connection it also names that
    connection's `allow_classical_key_exchange` setting.
  - Cause 2: certificate verification failed.
  - Cause 3: the TCP connection failed: it was refused, name resolution
    failed, or it timed out.
  - Cause 4, SMTP only: the server did not offer STARTTLS or refused the
    command. The message says the server does not support STARTTLS, so
    the mail was not sent, and advises enabling STARTTLS on the server
    or using port 465.
- Where a library hides the error code, for example by wrapping a TLS
  error in a generic socket error, read the cause from the remaining
  message and from the original error it wraps. A failure that cannot
  be classified is recorded as cause 1.
- Never retry with weaker settings: another profile, another TLS
  version or plaintext. An existing retry with the same settings stays
  only for causes 2 and 3 and for an unclassifiable failure recorded as
  cause 1; an identified cause 1 and cause 4 fail at once.
- The repository's own `TLS key exchange settings` section lists every
  external client with its peer or peers; its profile, which is the
  default profile, library defaults, or customer-configured together
  with where `allow_classical_key_exchange` is set; the evidence for
  that profile, which for a fixed peer is the hosts checked and the
  date, and for library defaults also the refused host and the date;
  and where its failure shows. A pull request that adds an external
  client adds it there in the same pull request, after checking a
  fixed peer's hosts with a hybrid-only handshake.

### Cryptography

Where the crate handles key material or secrets:

- Compare secrets, tokens, MACs, and certificate fingerprints in
  constant time — `constant_time::verify_slices_are_equal`, from
  whichever crypto stack the crate already depends on; `ring` and
  `aws-lc-rs` both spell it that way. Never `==`: the derived
  `PartialEq` on a secret-bearing type is a timing oracle. A crate
  with no such stack does not grow a hand-written loop instead —
  nothing stops the compiler turning one back into an early return.
- Draw key material, and any value whose security rests on being
  unguessable (session identifiers, API keys, opaque bearer tokens),
  from a cryptographically secure source — the same stack's
  `rand::SystemRandom`. Never a general-purpose PRNG, a timestamp, or
  a process ID. A signed token such as a JWT is not drawn this way at
  all: its strength comes from the signing key, which is key material.
- A nonce must meet whatever its construction documents, which is
  usually uniqueness under a given key rather than randomness. Counter
  and deterministically derived nonces are correct where the algorithm
  calls for them. What is never acceptable is reusing one under the
  same key.
- Do not implement a cryptographic primitive by hand. If the operation is
  not available in an existing dependency, that is a design discussion,
  not a coding task.

### Visibility, imports, and modules

- **Visibility**: Expose the minimum necessary scope.
  - Prefer `pub(super)` or `pub(crate)` over `pub`. Use `pub` only for
    library public APIs exported from `lib.rs`.
  - When adding a new item, start with the most restrictive visibility and
    widen only when a compiler error or an explicit design decision
    requires it.
- **Imports**: Do NOT use wildcard imports (`use module::*`). The only
  exception is `use super::*` inside `#[cfg(test)]` test modules.
- **Module files**: Prefer `module_name.rs` over `module_name/mod.rs`. Use
  the named sibling file style introduced in Rust 2018.

### Constants and comments

- Use `const` for fixed values instead of "magic strings/numbers".
- Define constants at the top of the file. A `const` used by exactly one
  function may live inside that function.
- Keep test-only constants near the tests for readability.
- Delete redundant or "noisy" comments that just describe code syntax.

### Documentation (rustdoc)

- Every public item opens its doc comment with one concise summary
  sentence. For functions that sentence starts with a verb in the
  **third-person singular** ("Creates...", "Returns...",
  "Calculates..."); types, traits, modules, and constants take a noun
  phrase instead ("A connection pool that...").
- Every public function returning `Result` needs an `# Errors` section,
  and every one that can panic needs a `# Panics` section, describing the
  conditions rather than restating the type.
- Mark functions whose return value is the entire point with `#[must_use]`.

### Dependencies

- Adding a dependency requires a stated reason. Prefer the standard
  library, then an existing dependency of the crate, before adding a new
  one.
- Do not add a dependency for functionality that a crate already in
  `Cargo.toml` provides.

### Testing

- Use `tempfile::tempdir()` for tests that need temporary files or
  directories. Never write to fixed paths.
- Do not change process-wide state in tests, such as the environment,
  the working directory, the umask, the locale, or a signal handler.
  `cargo test` runs tests as threads in one process, so the change is
  visible to every test running beside it, and what fails is whichever
  test read the value at that moment, with no trace of the cause. A
  lock shared between tests serialises only the tests that take it, and
  restoring the value afterwards narrows the window without closing it.
  Where the behaviour under test depends on such a value and cannot be
  passed it, the test re-runs the current test binary with `--exact`
  and its own full name, marking the child with an environment variable
  set through `Command::env`; only the child changes the value and runs
  the body. The parent asserts that the child passed and ran exactly
  one test, because libtest reports a filter that matched nothing as a
  success.
- Do not mutate the process environment in tests with `env::set_var` or
  `env::remove_var`. In Rust 2024 these are `unsafe`: outside Windows,
  another thread reading the environment concurrently can cause
  undefined behaviour. A `Mutex` shared between tests does not make the
  call sound — it serialises only the code that takes the lock, not a
  runtime thread or a dependency reading in the background. Where a
  test already mutates the environment, remove the mutation rather than
  adding another lock.
- Test environment-dependent behaviour by passing the value in — as a
  parameter, a configuration map, or a resolver the test substitutes.
  For a child process, set its environment with `Command::env`,
  `Command::env_remove`, or `Command::env_clear`, rather than changing
  this process's.
- Keep `env::var` at a thin composition boundary: read the values once
  and pass them to the logic underneath. Test that boundary through a
  child process when an exact environment must be asserted; logic that
  receives its values needs no environment at all.
- Do not synchronise with `sleep`. Await the condition, or use
  `tokio::time` pause/advance with the `test-util` feature.
- Do not hard-code port numbers; bind port 0 and read back the assigned
  address.
- Tests must not reach the network. Use a local mock server.

### Linting and formatting

- **Linting**: Code MUST pass `cargo clippy` with `-D warnings`, over
  every target and every feature configuration the crate supports. The
  repository-specific section below names the exact invocations; they
  must match what CI runs.
  - `--all-targets` covers lib, bins, tests, benches, and examples. It
    does NOT touch features — with it alone, code behind a non-default
    feature is never linted at all.
  - `--all-features` is correct only when every feature can be on at
    once. Where a crate has mutually exclusive features, that
    combination does not compile; lint each configuration separately
    with `--no-default-features --features <name>`.
- **Formatting**: Code MUST be formatted with `rustfmt`. `group_imports`
  is still nightly-gated, so it cannot live in `rustfmt.toml` — pass it on
  the command line, exactly as CI does:

  ```sh
  cargo fmt -- --config group_imports=StdExternalCrate
  ```

  Plain `cargo fmt`, including editor format-on-save, will NOT group
  imports and will produce a result CI rejects.
- **`#[allow(...)]`**:
  - Avoid `#[allow(...)]` as much as possible.
  - If `allow` is necessary, you MUST add a comment explaining why.
  - Exceptions: `clippy::too_many_lines` can be treated loosely.
<!-- END shared:rust -->

<!-- BEGIN shared:changelog -->
## Changelog

- `CHANGELOG.md` is generated by the release tool. Nobody edits it
  outside the release pull request that tool opens: an edit made
  anywhere else is overwritten by the next release.
- Its entries are the titles of the pull requests merged since the last
  release. A pull request's title is therefore its changelog entry, and
  the Commit messages rules say how to write it.
<!-- END shared:changelog -->

## Language

- Code comments: English.
- Commit messages: English.
- GitHub issue and pull request bodies, and comments on them: English.

## TLS key exchange settings

1. `default_profile_provider` in `src/tls.rs` is the one definition of the
   default profile: X25519MLKEM768 alone with TLS 1.3 cipher suites. Every
   server and every client, internal or external, with classical key exchange
   not allowed uses it and restricts itself to TLS 1.3.
2. Operator-configured external clients trust the OS store:
   - The ACME client `build_http_client` without `trust.ca_bundle_path`
     (`agent.toml` `server`) uses the default profile unless `[trust]`
     `allow_classical_key_exchange = true` selects the process-default
     provider (library defaults). Failure shows in the output and exit status
     of `bootroot-agent --oneshot` and in the daemon's issuance log line.
   - `OpenBaoClient::new` for `https://`, directly or as the `with_local_trust`
     fallback without a local bundle (`--openbao-url`, `state.json`), uses
     the default profile unless `--openbao-allow-classical-key-exchange` or
     `state.json` `openbao_allow_classical_key_exchange` allows library
     defaults. Failure shows in the CLI command's error output and exit
     status. `http://` is plain HTTP.
   Fixed external providers using the library defaults: None.
   List any new client toward an external service here in the same pull
   request, with its profile, the reason, and where its failure shows.
3. Remaining exceptions:
   - step-ca has no key-exchange group setting and still accepts clients
     offering only X25519. bootroot restricts it to TLS 1.3 through
     `ca.json`. bootroot's clients toward it offer only X25519MLKEM768, so
     step-ca negotiates it with every bootroot client. If no step-ca
     release adds key-exchange group configuration by 2027-06-30, re-decide
     the exception: TLS termination in front of step-ca, or a patched
     image.
   - step-ca's PostgreSQL client offers X25519, P-256, P-384 and P-521 next
     to X25519MLKEM768, and step-ca has no setting for its groups.
     PostgreSQL accepts only X25519MLKEM768 over TLS 1.3, so every
     connection negotiates it.
   - The OpenBao Agent sidecars, `openbao-agent-stepca` and
     `openbao-agent-responder`, offer the same classical groups next to the
     hybrid ones, and the agent's `vault` stanza has no setting for its
     groups or TLS version. OpenBao's TLS API listener accepts only
     X25519MLKEM768 over TLS 1.3, so every TLS connection negotiates it.
   - OpenBao's cluster listeners, `127.0.0.1:8201` of the API listener and
     `127.0.0.1:9102` of the metrics listener, accept X25519 and TLS 1.2.
     `tls_min_version` and `tls_key_exchange_preferences` do not apply to
     them, and `disable_clustering` is refused with Raft storage. They are
     bound to the container's loopback, are not published, and have no
     peer: bootroot runs a single OpenBao node. Every listener therefore
     keeps a `cluster_address` on `127.0.0.1`; without one, OpenBao listens
     on that listener's own host at the next port. Tests hold the three
     OpenBao configurations and both base compose files to this.

   With each OpenBao version update, check whether it has gained these
   settings for the agents or the cluster listeners, and use them if so.
   With each step-ca version update, check the same for its PostgreSQL
   client.

   External clients whose groups bootroot cannot set: None.

## Validation

- CI (workflow `CI`, `.github/workflows/ci.yml`) runs on pull requests and
  on pushes to `main`. Its jobs:
  - `Change Filter` (`changes`): decides whether the change is
    documentation-only, through `aicers/agent-instructions/change-scope`.
  - `Markdown`: `markdownlint-cli2` over the files the `globs` and
    `ignores` of the root `.markdownlint-cli2.yaml` select (`**/*.md`),
    and the shared instruction-block drift check. Not gated by the change
    filter.
  - `Quality Check` (`check`), not gated either:
    `cargo fmt -- --check --config group_imports=StdExternalCrate`,
    `cargo clippy --all-targets -- -D warnings`,
    `cargo doc --no-deps --document-private-items` with
    `RUSTDOCFLAGS: -D warnings`, `ruff format --check .`, `ruff check .`,
    `biome ci --error-on-warnings .`, `./scripts/check-docs.sh`, the eight
    `./scripts/validate-*.sh` scripts, and `cargo audit`.
  - `Unit & CLI Smoke` (`test-core`): `cargo test` of the whole crate,
    the root-only cert-owner tests, the `monitoring_integration` and
    `db_provision_integration` targets with `-- --include-ignored`, the
    deploy compose no-build smoke, and an `infra install` / `init` /
    `service add` / `verify` smoke run.
  - `macOS Build & Test` (`test-macos`): on `macos-15`, for
    `aarch64-apple-darwin`, builds `bootroot-agent` and `bootroot-remote`,
    runs `codesign --verify --strict` on both, runs
    `cargo clippy --all-targets -- -D warnings`, and the library's tests,
    the two binaries' unit tests and the integration targets that drive
    them without Docker.
  - `Docker E2E (<arm>)` (`test-docker-e2e-matrix`): nineteen arms on
    `ubuntu-26.04`, one `scripts/impl/run-*.sh` scenario each.
  - `Registrar Redteam (docs-only)`: the `registrar-redteam` arm alone,
    run only for a documentation-only change, which skips the three jobs
    above.
  - `CI Gate` (`gate`): passes only when `Change Filter` succeeded and
    every other job passed or was skipped.
- Run local checks on the host's own operating system: macOS on a Mac,
  Linux on a Linux host. Do not use a container, a virtual machine or
  another operating system in its place. The containers a Docker E2E arm
  starts (OpenBao, step-ca, PostgreSQL, the HTTP-01 responder) are the
  system under test, not a host: the bootroot binaries and the harness
  run on the host itself. A CI job or matrix entry that exists only to
  cover another operating system or platform is left to CI; every other
  check applies on any host that can run its commands.
- A change is documentation-only when the `changes` job in
  `.github/workflows/ci.yml` counts every changed path as documentation:
  each is on the built-in list of `aicers/agent-instructions/change-scope`
  or on its `docs-paths` input, and none is on its `not-docs-paths` input.
  For such a change run only `markdownlint-cli2` and, for a change under
  `docs/` or to `mkdocs.yml`, `./scripts/check-docs.sh` (see
  Documentation Build below). Build and test no code.
- Local test scope. For any other change, run these before pushing, and
  leave the rest to CI:
  - `Quality Check` in full: `./scripts/preflight/ci/check.sh`, then each
    `./scripts/validate-*.sh`. `check.sh` needs `ruff`, `biome`,
    `cargo-audit` and `mkdocs-material` with `mkdocs-static-i18n` on the
    host, as the job installs them.
  - The unit tests of each changed `.rs` file's module, by module path.
    For the library, `cargo test --lib <module path>::`; for a module of
    a binary, `cargo test --bin <binary> <module path>::`, where
    `<binary>` is `bootroot` (`src/main.rs` and the modules it declares,
    such as `commands`, `cli` and `state`), `bootroot-remote`,
    `bootroot-agent` or `bootroot-http01-responder`. A change to
    `src/commands/rotate/infra_cert.rs` runs
    `cargo test --bin bootroot commands::rotate::infra_cert::`, and one to
    `src/registrar/verbs/limiter.rs` runs
    `cargo test --lib registrar::verbs::limiter::`.
  - The integration tests under `tests/` that drive the changed code:
    `cargo test --test <file>`. A change to a `bootroot` subcommand runs
    its `tests/bootroot_<subcommand>.rs` where one exists (`init` and
    `infra` are in `tests/bootroot_cli.rs`); the change to
    `src/commands/rotate/infra_cert.rs` above also runs
    `cargo test --test bootroot_rotate`, and one to
    `src/bin/bootroot-remote/bootstrap.rs` runs
    `cargo test --bin bootroot-remote bootstrap::` and
    `cargo test --test bootroot_remote`. For a change to monitoring, run
    `cargo test --test monitoring_integration -- --include-ignored`; for
    one to PostgreSQL provisioning (`src/db.rs`, the `init` database
    step), `cargo test --test db_provision_integration -- --include-ignored`.
  - Every test written or changed in the branch, and every test the issue
    or the pull request's test plan names.
  - `./scripts/preflight/ci/deploy-no-build-smoke.sh`, for a change to
    `docker-compose.deploy.yml`, `deploy/`, `docker/`,
    `openbao/openbao.hcl`, `responder.toml.compose`,
    `scripts/runtime_images.py`, the `infra install` image-archive and
    `--no-build` path in `src/commands/infra.rs`, or the smoke script
    itself. It runs the `linux/amd64` images the pins approve; where the
    host's Docker cannot run them, leave it to CI.
  - Each Docker E2E arm, from the list below, whose area the change
    touches, and only those arms. Never widen to the whole crate's
    `cargo test` or to the whole matrix.

  A change with no module of its own, such as `Cargo.toml`, `Cargo.lock`
  or a workflow, runs `Quality Check`, every test written or changed in
  the branch, and any arm the rule under the list below selects.
  Tests compiled only on Linux, such as those behind
  `#[cfg(target_os = "linux")]`, do not build on macOS; on a Mac, leave
  them to `Unit & CLI Smoke`. An issue that says which tests or arms to
  run locally overrides this list.
- Run one arm by itself with
  `scripts/preflight/ci/e2e-matrix.sh --only <arm>`, which builds the
  binaries and runs that arm as CI does; repeat `--only` for several. Do
  not run `scripts/preflight/run-all.sh` or `e2e-matrix.sh` without
  `--only` as a pre-push step. `README.md` and `docs/*/e2e-ci.md`
  describe `run-all.sh` as the full local equivalent of CI; for an agent,
  this section governs. An arm, its script under `scripts/impl/`, and the
  area that selects it:
  - `local-no-hosts` (`run-local-lifecycle.sh`): the local-file delivery
    path — `infra install` and `infra up`, `init`, `service add`,
    `verify`, the `rotate` subcommands `force-reissue`,
    `approle-secret-id`, `openbao-recovery`, `responder-hmac`,
    `stepca-password`, `db` and `ca-key`, the `bootroot-agent` daemon and
    fast-poll loop (`src/bin/bootroot-agent.rs`, `src/daemon.rs`,
    `src/fast_poll.rs`, `src/acme*`), the HTTP-01 responder
    (`src/bin/bootroot-http01-responder/`), `docker-compose.yml`,
    `docker/` and `openbao/`. It is also the arm for code every arm passes
    through, such as `src/openbao.rs`, `src/config*`, `src/tls.rs`,
    `src/state*` and `src/main.rs`: run it, plus any other arm whose
    behaviour the change alters. A changed file under `src/` that no arm
    below names selects this arm.
  - `local-hosts` (`run-local-lifecycle.sh`, `RESOLUTION_MODE="hosts"`):
    a change to how step-ca and the responder are reached by host name,
    or to the `hosts` branches of the lifecycle scripts.
  - `remote-no-hosts` (`run-remote-lifecycle.sh`): the remote-bootstrap
    delivery path — `src/bin/bootroot-remote/`, `src/remote_bootstrap.rs`,
    `src/commands/service/remote_bootstrap.rs`, and the updates a remote
    node's agent picks up from the `rotate` subcommands `force-reissue`,
    `approle-secret-id`, `trust-sync` and `responder-hmac`
    (`src/commands/rotate/approle.rs`, `src/commands/trust.rs`).
  - `remote-hosts` (`run-remote-lifecycle.sh`, `RESOLUTION_MODE="hosts"`):
    as `local-hosts`, for the remote path.
  - `rotation` (`run-rotation-recovery.sh`): re-applying a rotated
    secret_id, EAB, responder HMAC or trust bundle with `bootroot-remote
    bootstrap` across many services against a mock OpenBao, and
    recovering from a failed one — `src/bin/bootroot-remote/`,
    `src/trust_bootstrap.rs` and `scripts/impl/mock-openbao-server.py`.
    It never runs `bootroot rotate`.
  - `reinit-recovery` (`run-reinit-recovery.sh`): `reinit` and `clean`
    (`src/commands/reinit.rs`, `src/commands/clean.rs`), and the OpenBao
    bind they must preserve.
  - `stepca-san` (`run-stepca-san.sh`): `infra install --stepca-bind`, and
    the `ca.json` keys `init` writes (`dnsNames`, `metricsAddress`,
    `authority.policy`, `tls.minVersion`) with
    step-ca's OpenBao Agent template
    (`src/commands/init/steps/stepca_setup.rs`).
  - `openbao-tls-no-delta` (`run-openbao-tls-no-delta.sh`):
    `--openbao-bind`, `--openbao-tls-required`, the `openbao-exposed`
    override, and `init`'s move of OpenBao to TLS
    (`src/commands/init/steps/openbao_tls.rs`, `openbao_transition.rs`).
  - `openbao-tls-reown` (`run-openbao-tls-reown.sh`): `rotate infra-cert`
    and the ownership of `openbao/tls` and `secrets/`
    (`src/commands/rotate/infra_cert.rs`,
    `src/commands/init/steps/openbao_tls.rs`).
  - `two-instance` (`run-two-instance-isolation.sh`): the install
    identity — `--instance-name`, Compose project and container names,
    published host ports and the responder's DNS aliases
    (`src/commands/compose_project.rs`, `container_name.rs`, `dotenv.rs`,
    `dns_alias.rs`).
  - `registrar-verbs` (`run-registrar-verbs-e2e.sh`): `src/registrar/verbs*`;
    the arm runs the `#[ignore]`d `registrar::verbs::tests`.
  - `registrar-internal` (`run-registrar-internal-e2e.sh`):
    `src/registrar/internal*`; the arm runs the `#[ignore]`d
    `registrar::internal::tests::live`.
  - `registrar-internal-init` (`run-registrar-internal-init-e2e.sh`): an
    endpoint-enabled `init` and the bootroot-internal credential
    (`src/commands/init/steps/registrar_internal.rs`,
    `src/commands/rotate/registrar_internal.rs`, `src/registrar_certs*`).
  - `registrar-internal-init-routable` (the same script with
    `BIND_MODE=routable`): a change to that path's handling of a routable
    bind address.
  - `registrar-redteam` (`run-registrar-redteam.sh`): the registrar
    endpoint and its credential boundary — `src/registrar/endpoint*`,
    `audit*`, `audit_store*` and `openbao_audit*`, the daemon's registrar
    handler in `src/daemon.rs`, `src/commands/registrar*` and
    `src/commands/audit_store*`.
  - `registrar-ca-rotation` (`run-registrar-ca-rotation-e2e.sh`):
    `rotate ca-key` on an endpoint host (`src/commands/rotate/ca.rs`,
    `registrar_endpoint*`, `registrar_targets.rs`,
    `src/registrar_renewal.rs`).
  - `secrets-owner` (`run-secrets-owner.sh`): a root-run `infra install`
    and `init` over a `secrets/` another account owns — the ownership and
    mode of what they write under `secrets/`, and the descriptor-relative
    writes there (`src/fs_util/secrets_tree.rs`, the staged publish and
    `ensure_shared_secrets_dir*` in `src/fs_util.rs`, the exposure
    overrides in `src/commands/guardrails.rs`, `init`'s writers under
    `secrets/` in `src/commands/init/steps/`, `src/commands/openbao_unseal.rs`
    and the audit override in `src/commands/audit_store.rs`).
  - `openbao-user` (`run-openbao-user.sh`): `infra install --openbao-user`
    — the uid `OpenBao` runs as, the `openbao` service's `environment` and
    entrypoint in both base compose files, the hand-over of `OpenBao`'s
    TLS key to that uid and bootroot's check of it
    (`src/commands/container_user.rs`, the `--openbao-user` handling in
    `src/commands/infra.rs`, `issue_openbao_tls_cert`,
    `hand_over_openbao_tls_key` and `hand_over_tls_key` in
    `src/commands/init/steps/openbao_tls.rs`, `validate_openbao_tls` in
    `src/commands/guardrails.rs`).
  - `postgres-user` (`run-postgres-user.sh`): `infra install
    --postgres-user` — the uid step-ca's `PostgreSQL` runs as, the
    `postgres` service's `environment`, entrypoint and `command` in both
    base compose files, the entrypoint's re-owning of the data volume, and
    the hand-over of `PostgreSQL`'s TLS key to that uid
    (`src/commands/container_user.rs`, the `--postgres-user` handling in
    `src/commands/infra.rs`, `issue_postgres_tls_cert` and
    `hand_over_postgres_tls_key` in `src/commands/init/steps/postgres_tls.rs`,
    `hand_over_tls_key` in `src/commands/init/steps/openbao_tls.rs`).

  A change to an arm's script, to its block in `ci.yml` or
  `e2e-matrix.sh`, or to a `scripts/impl/lib/` file it sources selects
  that arm; for a library file sourced by many arms, run one of them and
  leave the rest to CI.
- What a host cannot run is left to CI. Say in the pull request body
  which designated arms ran and passed locally, which did not run, and
  why. This is not licence to weaken, skip, `continue-on-error`, or delete
  a check to make a local run pass.
  - Passwordless `sudo` (`sudo -n`): `local-hosts` and `remote-hosts` edit
    `/etc/hosts`; `openbao-tls-reown` re-owns `secrets/` and rotates as
    root; `registrar-internal-init` and its routable arm run `init` as
    root, because an endpoint-enabled `init` publishes the
    bootroot-internal credential root-owned; `registrar-redteam` and
    `registrar-ca-rotation` run the endpoint daemon as root;
    `secrets-owner` creates an account, hands it `secrets/` and runs
    `infra install` and `init` as root; `openbao-user` does the same, gives
    `OpenBao` that account through `--openbao-user`, and runs `infra up`
    as root too; `postgres-user` does what `openbao-user` does, creates a
    second account for `--postgres-user`, and runs `rotate infra-cert` as
    root too.
  - Linux: the registrar endpoint is refused on any other operating
    system (`src/config/validation.rs`), and `registrar-redteam` also
    uses `setpriv`, so on macOS those two arms are left to CI.
    `secrets-owner`, `openbao-user` and `postgres-user` create their
    accounts with `useradd` and read owners and modes with GNU `stat` and
    `find`, so they are left to CI there too.
  - The host's TLS tools: the harnesses reach OpenBao's TLS listener and
    the responder admin API with the host's `curl` and `openssl`, and the
    registrar endpoint with the host's `python3` `ssl` module. All must
    offer X25519MLKEM768 (OpenSSL 3.5 or later, as on Ubuntu 26.04).
    Where they do not — an older OpenSSL, or LibreSSL as macOS ships —
    leave the arms that need them to CI.
  - The bind-host guard of `reinit-recovery`, `stepca-san`, the two
    `openbao-tls-*` arms, `registrar-internal-init-routable`,
    `secrets-owner`, `openbao-user` and `postgres-user` defaults
    to `172.17.0.1`, the Docker bridge gateway on Linux. Where Docker has
    no such interface, set `OPENBAO_BIND_HOST`, `STEPCA_BIND_HOST` or
    `BIND_HOST` to an address the host holds, as `docs/en/e2e-ci.md`
    describes.
  - Left to CI on every host: the whole crate's `cargo test`, the
    cert-group regression and the root-only cert-owner tests (CI
    provisions a group and runs them through `sudo` and `setpriv`), the
    `Unit & CLI Smoke` CLI steps, every arm the change does not select,
    `Registrar Redteam (docs-only)`, and the drift check in `Markdown`.
    The generated regions of this file are never edited here.
- When a CI job fails, reproduce it locally by name, fix it, and push. For
  `Docker E2E (<arm>)`, run `e2e-matrix.sh --only <arm>`, not the
  matrix. For
  a failing test in `Unit & CLI Smoke`, rerun that test by name
  (`cargo test --test <file> <name>` or
  `cargo test --bin <binary> <module path>::<name>`), not the whole suite;
  for a failing smoke step, rerun that step's commands from `ci.yml`. For
  `Quality Check`, rerun the failing step's command.
- Before requesting review, ensure every CI job passes on the pushed
  branch.
- The extended E2E suite is scheduled CI coverage in
  `e2e-extended.yml`, not a per-pull-request requirement. Run
  `scripts/preflight/ci/e2e-extended.sh` only for investigation or when
  a run is explicitly requested.

## Documentation Build

- A change under `docs/` (or to `mkdocs.yml`) MUST pass
  `mkdocs build --strict`. Run `./scripts/check-docs.sh`, which is what CI
  runs: it verifies the vendored theme, builds with `--strict`, and asserts
  the built pages link the theme stylesheets and that every referenced
  theme asset reached `site/`.
- No theme setup is required. The shared docs theme is vendored under
  `docs/theme/` and committed, so a fresh clone builds the manual with no
  network access and no `gh` — only `pip install mkdocs-material
  mkdocs-static-i18n`.
- Never edit anything under `docs/theme/`. The installer records a content
  digest in `docs/theme/.meta` and the CI verification step fails on any
  drift. Changes there belong in
  [aicers/docs-theme](https://github.com/aicers/docs-theme).
- To adopt a new theme release, edit `version` in `docs/theme.toml`, run
  `./scripts/fetch-theme.sh` (needs `gh`), and commit the resulting
  `docs/theme/`.
- `mkdocs.yml` inherits `docs/theme/mkdocs-base.yml`. MkDocs merges
  mappings recursively but replaces lists and scalars wholesale, so do NOT
  redeclare `theme.features`, `markdown_extensions`, `extra_css`, or
  `exclude_docs` here — even partially. Doing so silently discards
  everything the base defines for that key.
