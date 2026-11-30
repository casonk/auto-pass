# LESSONSLEARNED.md

Tracked durable lessons for `auto-pass`.
Unlike `CHATHISTORY.md`, this file should keep only reusable lessons that should change how future sessions work in this repo.

## How To Use

- Read this file after `AGENTS.md` and before `CHATHISTORY.md` when resuming work.
- Add lessons that generalize beyond a single session.
- Keep entries concise and action-oriented.
- Do not use this file for transient status updates or full session logs.

## Lessons

- Document the repository around its real execution, curation, or integration flow instead of only the top-level folder list.
- Keep local-only, private, reference-only, or generated boundaries explicit so published or runtime behavior is not confused with offline material or non-committable inputs.
- Re-run repo-appropriate validation after changing generated artifacts, diagrams, workflows, or other CI-facing files so formatting and compatibility issues are caught before push.

- Document secret-wrapper utilities around three seams: env/profile resolution,
  secret-context resolution, and subprocess execution.
- Show read and write paths separately when create-on-miss behavior is a real
  branch of the implementation.
- Keep local cache files and local env files explicit in the architecture, but
  never inspect or record their secret contents.
- When adding profile-aware downstream integrations, prefer
  `load_config_environment(path, profile=...)` over manually mutating
  `AUTO_PASS_PROFILE` plus a second profile-apply step.
- For direct downstream consumers of `auto-pass`, standardize on a tracked
  `config/auto-pass.example.ini` plus gitignored `config/auto-pass.ini` for
  repo-local defaults; keep older compatibility flows like the origin repo's
  `pf.env.local` (the `PF_`-prefixed variables) separate instead of forcing the
  same file shape everywhere.
- Keep tracked example configs scrubbed of real account identifiers, email
  addresses, hostnames, and live KeePass entry names; use obvious placeholders
  that show the shape without mirroring the operator's private vault layout.
- When scrubbing tracked placeholder entry names, preserve any naming
  conventions that code depends on, such as suffix-based heuristics like
  `@refresh`, so privacy cleanups do not silently weaken runtime behavior.
- When `auto-pass` invokes downstream tools that can themselves resolve
  credentials through `auto-pass`, add an explicit suppression guard so
  notification or audit hooks do not recurse through sibling repos like
  `shock-relay`.
- A same-UID Unix-socket check is not sufficient for an operation that returns
  the in-memory master password. Resolve the caller's repository, require a
  separate explicit `admin_repos` grant before revealing even the vault's lock
  state, and audit successful master-context handoffs without the secret.
- An authorization editor must round-trip every independent grant it does not
  edit. Rewriting only repository read paths can silently delete top-level
  admin grants or per-repository write grants, turning an unrelated UI change
  into an outage or privilege-policy drift.
- For downstream consumers that need multiple vaults, keep a local gitignored
  DB alias index (for example `config/keepass-dbs.local.json`) alongside the
  env/profile file. Let aliases map to vault paths plus optional password-source
  entries in another vault so sibling repos can resolve split-vault access
  without hardcoding local `.kdbx` paths or duplicating secondary-vault
  passwords in repo-specific config.
- A browser recovery service must not fetch its own bootstrap credential from
  the vault it exists to unlock. Seal only a narrow, high-entropy web login
  token with the TPM, pass it through systemd's credential directory, and keep
  the vault password interactive. Treat an explicitly configured missing or
  empty credential as a fail-closed startup error rather than falling back to
  the locked vault.
- A successful `systemctl is-active` check only proves that the service process
  has started; it does not prove that an HTTP server has finished binding its
  socket. Cutover installers should poll the actual health endpoint for a
  bounded interval before declaring failure and invoking rollback.
- A system service should not use a console-script executable below a user's
  home directory: PID 1 may need to resolve it before dropping privileges, and
  root-squashed or otherwise restricted home mounts can turn that into
  `203/EXEC`. Execute a system Python path and supply the checkout's source path
  explicitly when the service intentionally runs checkout code.
- Journal-only logging is a Linux deployment choice, not an application-wide
  assumption. A cross-platform credential tool should default to private,
  rotating files where no journal is available, while keeping Linux
  journal-first and applying the same redaction filter to every destination.
- A shared-theme consumer must not locally shrink themed text with fixed `rem`
  sizes and then stack relative helpers such as Bootstrap's `small`. Use the
  theme's font-size token directly for selectable or scrollable content, and
  render the complete value that a click will select rather than hiding it only
  in a tooltip.

- `keepassxc-cli merge` matches by UUID and leaves an entry in the target's
  recycle bin when its UUID is already there, without an error. Export both
  sides after a merge and prove every expected entry is live.
- A shared email address, user name or password does not make two entries
  duplicates. Merge only copies of one login, and ask when logins differ.
- Order moves and deletions by entry and folder `LocationChanged`. A folder's
  modification time also changes when entries are added or removed.
- Key vault comparisons by UUID, not by path: two entries can share one path,
  and a path-keyed map hides one of them.
- Never give a vault copy a prefixed folder inside the database it came from;
  that duplicates every entry. Merge it back to its original paths.
- `keepassxc-cli` replaces a database file when saving. Work on a private copy
  and overwrite the original's contents to keep its owner and ACL.
- Tests that skip without an external binary report success while covering
  nothing. Give CI a job that has the binary.
- Do not call the CLI's `main()` from inside a command: it reloads the env file
  over the caller's settings. Parse the arguments and call the command function.
- KDBX 4 exports timestamps as base64 and KDBX 3 as ISO 8601; use
  `kdbx.parse_time`, which reads both.

### Invoking auto-pass from outside its repo root

- `auto-pass get ...` looks for `config/auto-pass.env.local` relative to the shell's CWD.
  Running it from any directory other than the auto-pass repo root causes it to silently
  return empty output instead of an error.
- Always pass `--env-file /path/to/auto-pass/config/auto-pass.env.local` when invoking
  auto-pass from automation scripts or from a different working directory.
- Do not suppress stderr with `2>/dev/null` without also validating that the returned
  value is non-empty; an empty PAT stored as a GitHub secret will fail just as the
  original missing secret did.
