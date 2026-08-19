# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com), versions follow [SemVer](https://semver.org).

## 0.5.1 — 2026-08-19

### Fixed

- **`guard` failed open when it crashed, while promising the opposite.** Denials work by
  printing a decision and exiting `0`. An uncaught exception exits `1` with nothing on stdout,
  which Claude Code treats as a non-blocking hook error — so the tool call went through
  unchecked. Meanwhile the README said *"Fail-closed on crash. A guard that crashes silently is
  worse than no guard — it gives false confidence."* It described its own bug.

  `main()` is now wrapped: any escaping exception denies the call and says why. Verified by
  feeding the hook malformed input — it denies — and a normal call — it stays silent.

- **`guard`'s deny messages linked to a 404.** They pointed at `blob/main/SECURITY-PATTERNS.md`;
  the file lives under `plugins/guard/docs/`. That link is what a blocked user clicks.

- **`guard`'s README claimed "no log files in your home".** It writes
  `~/.claude/claukit-guard.log` on every block, including the first 200 characters of the
  command — which can capture a secret. Documented instead of removed: the audit trail is worth
  keeping, the false claim was not.

- **`guard` missed `curl -fsSL URL | bash`.** The RCE pipe pattern used `\S+` between the
  command and the pipe, which spans a single token — so any flag before the URL walked past it,
  and that is how nearly everyone writes it. `zsh`, `fish` and `dash` were also missing from the
  list of shells. Both fixed.

  This is not hypothetical: `voice` installs itself with `curl -LsSf … | zsh`, and the kit's own
  security hook did not see it. Fixing the pattern means the guard now blocks that install — see
  the note below.

- **The `guard` plugin no longer ships its test suite.** Installing it wrote the suite into
  `~/.claude/plugins/`, and those files contain textbook attack signatures as literal strings —
  reverse shells, `curl | bash`, `base64 -d | bash`, reads of `id_rsa`. They are never executed;
  they exist so the hook can be asserted to block them. But an endpoint agent scanning files on
  write does not need them to run: the strings on disk are enough.

  This isolated a machine on 2026-08-18. The gate added in 0.2.0 stops the suite from *running*
  outside CI, which was the wrong layer — the detection came from installing, not from running.
  Anyone with Defender, Sophos, CrowdStrike or similar would have hit the same thing simply by
  installing the plugin.

  The suite moves to `tests/guard/` at the repository root, outside any plugin directory, so it
  travels with the repo and with CI but never reaches a user's machine. Test paths to the hook
  and the CI workflow are updated accordingly; the gate stays as a second layer of defence.

## 0.5.0 — 2026-08-18

### Added

- **Autosave** (`sessions`) — a `UserPromptSubmit` hook that watches how full the context
  window is and, once it passes a threshold, asks Claude to run `/save` before answering.
  A long session otherwise dies at compaction with its state only in the transcript.

  Fires **once per session**: nagging is worse than not asking. `CLAUKIT_AUTOSAVE=0` turns
  it off, `CLAUKIT_AUTOSAVE_PCT` moves the threshold (70 by default). The flag lives under
  `~/.claude/.claukit/autosave/`, so nothing is written into your projects. Reads the
  transcript newest-first with `tac` or `tail -r`, whichever exists, and gives up rather
  than scanning a large file with neither.

## 0.4.0 — 2026-08-18

Everything the kit ships is now in English, and the commands have short names.

### Changed — breaking

- **Plugins renamed to English**: `inicio` → `start`, `sesiones` → `sessions`,
  `voz` → `voice`, `figma-cuentas` → `figma-accounts`. `backlog`, `inbox` and `guard`
  keep their names. **Reinstall from the marketplace** — the old names are gone.
- **Commands renamed**: `/guarda` → `/save`, `/retomar` → **`/continue`**, `/voz` →
  `/dictate`, `/figma-cuenta` → `/account`, `/atajos` → `/shortcuts`. `/task`, `/backlog`,
  `/inbox` and `/kit` are unchanged.

  `/continue` rather than the obvious `/resume`, because `/resume` is a Claude Code
  built-in and a plugin command by that name would shadow it.
- **The prompts themselves are in English**, not just the docs: the commands, the scripts
  and the welcome hook. A contributor who does not read Spanish could not maintain them
  before.
- **`CLAUKIT_INDICE` → `CLAUKIT_INDEX`.** The old name still works.

### Added

- **`CLAUKIT_LANG`** — everything the kit writes (backlog sections, session files, replies)
  comes out in **English by default**, and this sets your own: `es`, `fr`, `pt`… Every
  script announces the resolved language to the model, so it applies without repeating
  yourself each session.

### Fixed

- The inbox prompt no longer breaks on bash 3.2 (the one macOS ships): an apostrophe inside
  a heredoc nested in `$( )` swallowed the rest of the file. The English text is written
  without contractions.
- `/shortcuts` recognises shortcuts created by earlier versions instead of reporting them as
  foreign files.

## 0.3.1 — 2026-08-18

### Fixed

- **The rename no longer re-runs onboarding.** The welcome marker moved from
  `.claude-kit-bienvenida` to `.claukit-bienvenida` in 0.2.0, so anyone who had already
  been greeted got the introduction again after updating. The hook now migrates the old
  marker and stays quiet.

### Changed

- Onboarding and `/kit setup` both mention shortcuts now. Plugin commands always carry
  their plugin's name in front, and that is the first thing that grates when using the
  kit — better to explain it and offer `/atajos` than to let people discover the prefix
  on their own.

## 0.3.0 — 2026-08-18

### Added

- **`/atajos`** — short, prefix-free names for the kit's commands. Claude Code always
  namespaces plugin commands as `plugin:command` and offers no way to turn it off, so
  `/sesiones:guarda` is the only way in. Worse, sibling commands sit next to each other in
  the picker with the distinguishing part at the end, and people pick the wrong one.
  `/atajos` writes two-line personal commands in `~/.claude/commands/` that **delegate** to
  the plugin skill: no logic duplicated, both names keep working, no restart needed.

  Before writing anything it reports what each name would collide with — your own commands
  and the other installed plugins — and checks Claude Code's built-ins against the live
  session, since those can't be listed from disk. A shortcut shadowing `/voice` or
  `/resume` would take the built-in away from the user, so it proposes an alternative
  instead of writing it anyway. It never overwrites a command it didn't create without
  asking.

## 0.2.0 — 2026-08-17

**The kit is now called ClauKit**, and it absorbs the security hooks that lived in a
separate repository. Same product, published twice by accident.

### Changed

- **Name: `claude-kit` → `claukit`.** Restores the decision made on 2026-04-29: the name
  does not carry "Claude" inside it, which is an Anthropic trademark. Repository and
  marketplace both renamed, along with the environment variables (`CLAUDE_KIT_*` →
  `CLAUKIT_*`) and the welcome marker (`~/.claude/.claukit-bienvenida`).
  **No backwards compatibility** — anyone who had it installed must add the marketplace again.
- Documentation is now written in **English**, with a Spanish translation in
  [`README.es.md`](README.es.md).
- Every plugin declares its **category** and **type**, and ships its own README covering
  both the user and the LLM that installs it. See [CONTRIBUTING.md](CONTRIBUTING.md).
- `voz` moves from category `workflow` to `productivity`: `workflow` is not part of the
  vocabulary the Claude Code plugin catalog uses.
- The README no longer claims the kit "sends nothing anywhere" — `guard` queries OSV for
  CVEs. Package name and version travel, and `CLAUKIT_OFFLINE=1` turns it off.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org) from here on.

### Added

- **New plugin `guard`**, the seventh in the catalog: the security hooks from the former
  standalone repository. Blocks destructive commands, reads of secret-bearing files,
  `push --force`, and malicious, typosquatted or CVE-affected packages. Fails closed.
- **CI** (`.github/workflows/guard-tests.yml`) — the guard test suite now runs on every
  change to `plugins/guard/`.
- Non-interactive install documented: `claude plugin install <plugin>@claukit --scope user`
  skips the scope picker.

### Security

- **The guard test suite is opt-in and fails closed.** It hands the hook textbook attack
  signatures as strings — nothing is ever executed — but those strings travel on
  child-process command lines, where an endpoint agent reads them as a live intrusion. A
  local run got a developer host isolated from a corporate network on 2026-08-17. The suite
  now requires `CLAUKIT_ALLOW_GUARD_TESTS=1` and belongs in CI.

## 0.1.1 — 2026-08-14

### Fixed

- Project name no longer comes from a bare `basename`. In repositories living under
  `<Project>/dev` or `<Project>/src` — common enough — the backlog was titled
  "Backlog — dev". When the folder is named `dev`, `src`, `app`, `code`, `repo`, `main`,
  `trunk`, `www` or `site`, the parent directory name is used instead.

## 0.1.0 — 2026-08-14

First release. The kit leaves a personal setup (`claude-setup`, installed by cloning the
repo and linking symlinks) and becomes a plugin marketplace.

**Six packages, installable separately:** `inicio` · `backlog` · `sesiones` · `inbox` ·
`figma-cuentas` · `voz`.

### Changed

- No command assumes a folder layout any more. The project root is detected by markers and,
  when there is none, the user is asked instead of falling back to a default path.
- Brain folder name, root markers and project index location are configurable by
  environment variable.
- `/figma-cuenta` no longer assumes two specific accounts: it discovers whichever Figma MCP
  servers are connected.
- Onboarding introduces itself once and reports the commands actually installed.

### Security

- `/task` no longer interpolates task text into a shell line. A task containing quotes or
  `;` executed whatever followed; it is now written with a quoted heredoc.
- `/voz` requested `Bash(sh:*)` and `Bash(zsh:*)` — permanent permission to run anything.
  Reduced to `osascript` and `open`, and its remote installer is approved by the user.
- `/inbox` no longer accepts the first task as an argument: it travelled inside an
  AppleScript keystroke, where a `;` would have been typed as a command.
