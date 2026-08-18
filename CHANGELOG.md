# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com), versions follow [SemVer](https://semver.org).

## 0.4.0 — 2026-08-18

### Added

- **`ventanas`** — eighth plugin. `/ventanas` lays out every Ghostty window in a grid on one
  monitor, in a single step, for when several Claude Code sessions run in separate windows and
  you want to see all of them at once. Window managers like Rectangle, or the tiling built into
  macOS 26, move the focused window one at a time; this takes all of them. It moves windows and
  never touches the processes inside them.

  Ships `ghostty-grid`, a dependency-free JXA script installed into `~/.local/bin` on first
  run, so it also works from a terminal and from a keyboard shortcut with no Claude session
  open. `ghostty-grid-watch start` keeps the grid maintained as windows open, close, and get
  dragged; `--pause` / `--resume` suspend it when you want a window left alone. The watcher is
  deliberately blocked from `/ventanas` — it never returns and would hang the session.

  The watcher re-reads the display configuration on every pass and follows a change of target
  screen made while it runs. Resolving the monitor once at startup is not enough: unplug the
  external display and it keeps placing windows at coordinates that no longer exist, which
  macOS clamps into a pile at the edge of the remaining screen.

  **The watcher cannot run from a LaunchAgent.** A process started by launchd does not inherit
  Accessibility permission and, instead of failing, hangs on the first call with no error, no
  dialog and no log line: the agent reports as running and never does anything. It has to
  inherit the permission from a terminal, so it is started from the shell and is a singleton.

  Three things this had to work around, documented because they are not obvious:

  - Ghostty **renames its windows while running** (the Claude Code spinner), which breaks an
    Accessibility reference mid-call and reshuffles any title-based ordering. Windows are
    tracked by index and remapped by normalised title.
  - Ghostty **cancels a resize** when another instruction arrives on top of it, and takes a
    moment to settle. Placement runs in rounds and verifies the real result instead of
    trusting the call.
  - `NSScreen.visibleFrame` **does not subtract the menu bar macOS puts on secondary
    displays** (30 px on a Dell P2422HE, 33 px on a notched built-in), so the top row lands
    off-screen. The value cannot be derived, so it is measured — push a window into the
    corner, see where it actually lands — and cached per screen.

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
