# BACKLOG.md

Portfolio backlog for this repository. Pending items are candidates for execution —
manually or via crew-chief. Entries sourced from archility audit are tagged
`[archility:YYYY-MM-DD]`; manual entries use `[manual:YYYY-MM-DD]`.

The archility twice-weekly job populates this file automatically via `archility audit --write-backlog`.
To execute a backlog item with crew-chief: `crew-chief agent "Work on item: <item text>"`.
Mark items `[x]` when complete and move them to Done.

## Pending

- [ ] [bug-sweep:2026-12-02] **Medium — roll back a partial multi-vault consolidate write.** After all working
  copies are verified, `_run` overwrites each changed vault in sequence; if a later `_write_in_place` raises (for
  example, because that filesystem fills), earlier vaults remain updated while later vaults and the sync-state file
  remain old (`src/auto_pass/consolidate.py:691-705`). Restore every already-written target from its just-created
  backup on failure (or use a recoverable transaction), and add a failure-injection test that rejects mixed vault
  generations.
- [ ] [manual:2026-11-30] **Medium — let scoped write-back read KDBX 4 timestamps.** `scopes._parse_time` accepts only
  ISO 8601, so on a base64-timestamp export a two-sided change is always reported as an untrusted pod timestamp and
  the master is kept. Use `kdbx.parse_time` and add a both-sides-changed regression test.
- [ ] [bug-sweep:2026-11-29] **Medium — do not consume an unreadable scoped-vault write-back.**
  `_write_back` records `wb_seen` before `kdbx.read_entries`; a transient read/password failure therefore makes the
  unchanged return copy look already consumed on every retry, so an allowed password update can be silently stranded
  (`src/auto_pass/scopes.py:331-347`). Mark the signature only after a successful read (or persist a retryable failure
  state) and add a fail-then-retry regression test.
- [ ] [manual:2026-11-24] **Reboot-test the installed TPM browser unlock path.** The sealed credentials and system
  services are installed, enabled, and healthy. Reboot once, leave the vault locked, and prove the Auto Pass keypad
  opens and its `/daemon` page can unlock the daemon. This completes the paired wiring-harness sealed-PIN backlog
  item.

- [ ] [codecov:2026-11-20] **Raise patch coverage on PR #30: 47.5581% patched, 451 changed lines have no test coverage.** Files: src/auto_pass/consolidate.py (122 missing, 0%), src/auto_pass/cli.py (120 missing, 21.05%), src/auto_pass/kdbx.py (97 missing, 29.71%), src/auto_pass/scopes.py (81 missing, 70.86%), src/auto_pass/k8s.py (31 missing, 81.76%). Add tests for the uncovered lines. (codecov-pr:30, https://github.com/casonk/auto-pass/pull/30#issuecomment-7052159126)
- [ ] [manual:2026-10-15] **Ask GitHub Support to purge pre-rewrite commits** — this
  repository's published history was rewritten (most recently on 2026-10-15,
  to remove per-commit AI attribution trailers). GitHub keeps serving the old
  commits to anyone with a hash, and through the read-only `refs/pull/*` refs
  of earlier pull requests, until Support garbage-collects them. The request
  is filed once for the whole portfolio from traction-control's backlog; mark
  this done when an old hash returns 404 here. Never push an old clone's
  history back.

- [ ] [manual:2026-11-11] **Strip AI-attribution trailers added after the 2026-10-15 rewrite** — assistant
  co-author and session trailers are on the squash-merge message of the web fixes (#23). A pull
  request cannot remove them, since a merge only adds commits. Removing them means rewriting `main`:
  a trailer-only filter leaves every tree identical, but needs the branch ruleset that requires pull
  requests lifted for one force-push, then a re-sync of every clone, then the purge request above
  covering the new hash. Until then, put no attribution lines in commit messages or PR bodies;
  GitHub builds the squash message from them.

- [ ] [manual:2026-11-20] **Finish scoped vaults on the live K3s cluster** — the code and tests are in, but
  nothing has run against the cluster. Remaining: enable `secrets-encryption` (needs root, see
  `docs/k3s-scoped-vaults.md`), apply `scope manifest`, run `scope verify`, define the real
  `config/scopes.local.toml`, run `consolidate` (plan, then `--apply`), schedule `scope sync --apply` through
  clockwork, and wire the first writable service to `auto-pass scope return` (return-Secret transport).

## In Progress

## Done

- [x] [codecov:2026-11-30] **Raise patch coverage on PR #42: 0% patched, 1 changed lines have no test coverage.** Files: src/auto_pass/cli.py (1 missing, 0%). Already covered: the figure predates the `keepassxc-cli` job's upload, and the final report for #42 covers every changed line (2026-11-30). (codecov-pr:42, https://github.com/casonk/auto-pass/pull/42#issuecomment-7280782787)
- [x] [codecov:2026-11-30] **Raise patch coverage on PR #40: 25% patched, 402 changed lines have no test coverage.** Files: src/auto_pass/consolidate.py (343 missing, 24.28%), src/auto_pass/cli.py (59 missing, 14.49%). Added command and safety-stop tests and a CI job that has `keepassxc-cli`; local coverage is 97% for `consolidate.py`, with every consolidate command line in `cli.py` covered (2026-11-30). (codecov-pr:40, https://github.com/casonk/auto-pass/pull/40#issuecomment-7279616986)
- [x] [codecov:2026-11-25] **Raise patch coverage on PR #37: 96.875% patched, 1 changed lines have no test coverage.** Files: src/auto_pass/web/app.py (1 missing, 92.85%). Added a test that malformed `admin_repos` is refused without writing the allowlist (2026-11-30). (codecov-pr:37, https://github.com/casonk/auto-pass/pull/37#issuecomment-7150505798)
- [x] [manual:2026-11-24] **Restrict provisioning `admin_context` to explicit admin repositories.** Same-UID callers
  must also resolve to a repository in the allowlist's top-level `admin_repos`; authorization precedes lock-state
  disclosure, and successful context handoffs are audited without the secret.
