# inbox

> **Type:** command · **Category:** productivity · Part of [ClauKit](../../README.md)

A global inbox. You're deep in project A and remember three things about project B — and
typing them into the session you're in either derails it or loses them.

`/inbox` opens a **separate window** running Claude in inbox mode. You dictate tasks with
the project name first (`API: rotate the staging token`) and each one lands in that
project's backlog. The session you were in never notices.

## Install

```
/plugin install inbox@claukit
```

## What you get

| Entry point | Type | What it does |
|---|---|---|
| `/inbox` | command | Opens a new terminal tab with a Claude instance in inbox mode. |

Inside that window, one task per line, project name first. Routing comes from the project
index; unknown prefixes are asked about rather than guessed.

## Where it writes

- The `## Inbox` section of `<project>/brain/backlog.md`, for whichever project matched.
- `~/.claude/proyectos.yml` — the project index it routes with (aliases and paths). Shared
  with the `inicio` plugin's setup.

| Variable | Default | What it does |
|---|---|---|
| `CLAUKIT_INDICE` | `~/.claude/proyectos.yml` | Where the project index lives. |

## For the LLM

**When to run:** the user wants to note something for a *different* project than the one
they're working in.

**Contract:**
- The command takes **no task as an argument**, by design. The text would travel inside an
  AppleScript keystroke, where a `;` gets typed as a shell command in the new tab. Ask the
  user to dictate once the window is open.
- Route by prefix against the index. **If the prefix matches nothing, ask** — filing a task
  in the wrong project is worse than not filing it.
- Append to `## Inbox`. Never rewrite the file: the session that owns that project may have
  it open right now.
- **Do not commit.** Leave the change in the working tree and tell the user.

**Outside macOS + Ghostty:** don't attempt the AppleScript. Tell the user to open a tab
themselves and run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/inbox.sh"`.

## Requirements

macOS with [Ghostty](https://ghostty.org). It opens a tab with Cmd+T through AppleScript,
so macOS will ask for Accessibility permission the first time.

## Uninstall

```
/plugin uninstall inbox@claukit
```

`~/.claude/proyectos.yml` stays — remove it by hand if nothing else uses it.
