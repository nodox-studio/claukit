# sesiones

> **Type:** command · **Category:** productivity · Part of [ClauKit](../../README.md)

End the day without losing the thread. `/save` writes down where you got to — in the
project, in markdown — and leaves a startup prompt written **for Claude**, not for you.
`/continue` picks that up days later, in a fresh window, and continues.

The point isn't a diary. It's that the next session starts knowing what the last one knew.

## Install

```
/plugin install sessions@claukit
```

## What you get

| Entry point | Type | What it does |
|---|---|---|
| `/save [note]` | command | Saves the session: updates the backlog, refreshes the live context, and writes a session log with a startup prompt. |
| `/continue [n \| keyword]` | command | Lists the last 5 saved sessions and resumes the one you pick, open decisions included. |
| autosave | hook (`UserPromptSubmit`) | Once the context window passes a threshold, asks Claude to run `/save` before answering. |

## Autosave

A long session dies at compaction with its state living only in the transcript. This hook
watches how full the context window is and, **once per session**, tells Claude to save
before answering you — so the next window starts knowing what this one knew.

| Variable | Default | What it does |
|---|---|---|
| `CLAUKIT_AUTOSAVE` | `1` | Set to `0` to turn it off. |
| `CLAUKIT_AUTOSAVE_PCT` | `70` | Threshold, as a percentage of the context window. |

It fires once and then stays quiet: nagging is worse than not asking. The flag lives in
`~/.claude/.claukit/autosave/`, keyed by session — nothing is written into your projects.

## Where it writes

- `<project>/brain/backlog.md` — what got done, what's pending, decisions left open.
- `<project>/brain/context.md` — current state and next milestone, if the file exists.
- `~/.claude/projects/<project>/sesiones/<timestamp>_<slug>.md` — the session log.
- In collaborative mode, one ADR per closed decision under the project's decisions folder.

## For the LLM

**When to run:** `/save` when the user is wrapping up, or when context is running out.
`/continue` when they come back and want to continue something.

**Contract for `/save`:**
- The `!` block prints every path you need, plus `MODO` (`solo` | `colaborativo`). Use
  those paths; don't derive your own.
- `SIN_PROYECTO` means this directory is in no project. Ask where the brain should go —
  **never invent a path.**
- Rotate: keep only the last 3 sessions under `## Does`, move older ones to
  `brain/archivo.md`. Context is the scarce resource; an unbounded backlog defeats the
  purpose.
- Open decisions go in **structured** form, one per line, with options and a recommendation:
  `- [ ] <question> · opciones: <A (rec.)> / <B>`. That's what lets `/continue` turn them
  into a form.
- The startup prompt is addressed **to Claude, in the imperative** — which memories to
  read, which paths matter, what state things are in, what to do first. Not a summary for
  the user.

**Contract for `/continue`:**
- Read the chosen session file in full, plus its backlog and project memory, then **execute
  the startup prompt yourself**. Don't paste it at the user.
- Show a 2–3 line recap first, then the open decisions **as a form** (one question each) —
  recap first, form second, always.
- Open decisions belong to the user. **Do not resolve them yourself.**

**Never:** rewrite a whole backlog (append), or drop the previous state of a resume memory
in favour of a diary — it's a snapshot of *now*, history lives in the backlog and in git.

## Requirements

Claude Code. Scripts are bash (macOS and Linux).

## Uninstall

```
/plugin uninstall sessions@claukit
```

Everything it wrote stays readable without it: it's all markdown.
