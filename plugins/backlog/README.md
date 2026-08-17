# backlog

> **Type:** command · **Category:** productivity · Part of [ClauKit](../../README.md)

The backlog lives in **markdown, inside the project** — not in Claude's memory and not in
the chat. So it survives closing the window, it reads fine without Claude in front of it,
and git versions it like the rest of the code.

Two commands, two sides of the same file: one files a task, the other works through them.

## Install

```
/plugin install backlog@claukit
```

## What you get

| Entry point | Type | What it does |
|---|---|---|
| `/task <the task>` | command | Files a task without derailing what you're doing. One line in, back to work. |
| `/backlog [filter]` | command | Shows what's pending, helps you pick, and clears what's already done. |

## Where it writes

`<project>/brain/backlog.md`, and nothing else.

The project root is found by walking up from your current directory until it hits a marker
(`brain/`, `.git/`, `.claude/`). If there's no project, it says so and asks — it never
falls back to a guessed path.

| Variable | Default | What it does |
|---|---|---|
| `CLAUKIT_BRAIN_DIR` | `brain` | Folder name for the brain inside the project. |
| `CLAUKIT_MARKERS` | `brain .git .claude` | What counts as a project root. |

## For the LLM

**When to run:** `/task` when the user wants something noted without stopping. `/backlog`
when they ask what's pending, or want to review and close things.

**Contract:**
- The `!` block prints the resolved backlog path and the file's current contents. Use that
  path — do not re-derive it.
- If the block says `SIN_PROYECTO`, this directory belongs to no project. Say so in one
  line and offer to create a backlog here. **Do not invent a location.**
- **Append, never rewrite.** Another Claude session may be editing this same file right
  now. Write with an append, not a full-file replace.
- Write the task the user dictated — don't reword it into your own summary. If it's
  ambiguous, file it as given and flag the ambiguity separately.
- Sections are `## Does` (completed), `## Pendings` (`- [ ]` items), `## Decisiones` (open
  decisions, one per line with options) and `## Inbox` (fed by the `inbox` plugin).

**Never:** delete a file. `/backlog` removes *lines* for finished tasks, always in plain
sight, and that is the only deletion it performs.

## Requirements

Claude Code. Scripts are bash (macOS and Linux).

## Uninstall

```
/plugin uninstall backlog@claukit
```

Your `brain/backlog.md` files stay where they are — they're yours, and they're readable
without any of this installed.
