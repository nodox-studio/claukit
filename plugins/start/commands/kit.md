---
description: 🧰 GUIDE to ClauKit — what each piece does, which suit you, and initial setup
argument-hint: [setup]  (empty = guide only)
allowed-tools: Bash(ls:*), Bash(test:*), Bash(find:*), Read, Write
---
!`echo "OUTPUT_LANGUAGE: ${CLAUKIT_LANG:-en}"; echo; echo "INSTALLED PLUGINS:"; ls "$HOME/.claude/plugins/cache" 2>/dev/null | sed 's/^/  /' || echo "  (couldn't read it)"; echo; echo "PROJECT INDEX:"; test -f "${CLAUKIT_INDEX:-${CLAUKIT_INDICE:-$HOME/.claude/proyectos.yml}}" && echo "  yes — ${CLAUKIT_INDEX:-${CLAUKIT_INDICE:-$HOME/.claude/proyectos.yml}}" || echo "  doesn't exist yet"`

Argument: **$ARGUMENTS**

Write everything below in the language printed as `OUTPUT_LANGUAGE` above. If it says
`en`, write in English.

You are the way into **ClauKit**. The kit is a set of loose pieces for working with Claude
Code on long projects, where the hard part isn't writing code but **not losing the thread
between sessions**. Every piece installs on its own.

## What's in the kit

| Piece | Commands | What it's for |
|---|---|---|
| **backlog** | `/task` · `/backlog` | The backlog lives in markdown inside the project (`brain/backlog.md`). `/task` files a task without derailing what you're doing; `/backlog` reviews it with you, files it properly and clears what's done. |
| **sessions** | `/save` · `/continue` | `/save` writes the session state into the project and leaves a startup prompt; `/continue` picks it up days later and carries on where you left off, asking you first about the decisions left open. |
| **inbox** | `/inbox` | A separate window where you dictate tasks for *any* project, name first. Each lands in the right backlog, without interrupting the session you were in. |
| **figma-accounts** | `/account` | If you have several Figma accounts connected, tells you which is active and pins the right one. Avoids the classic "no edit access" that is really the wrong account. |
| **voice** | `/dictate` | Voice dictation with Whisper running locally, in a terminal pane. macOS + Ghostty. |
| **guard** | — (hooks) | Blocks destructive commands, reads of secret-bearing files, force pushes and malicious packages before they run. Fails closed. |
| **start** | `/kit` · `/shortcuts` | This guide, the initial setup, and short prefix-free names for all of the above. |

## What to do now

1. **Look above at what they have installed** and talk only about that; mention in one line
   what they're missing and why it might interest them, without pushing.

2. **Explain the mental model in 3 lines**, which is what actually needs understanding:
   project state lives in **markdown files inside the repo itself** (`brain/`), not in
   Claude's memory and not in the chat. That's why it survives closing the window, reads
   fine without Claude, and gets versioned with git.

3. **Recommend where to start** based on what they do: on a long project, `/save` at the end
   of each session is what changes things most. If they're starting right now, `/task` on the
   first thing that comes to mind.

4. **If the argument is `setup`** (or they say yes to configuring it), do the initial setup
   **by asking, assuming nothing**:
   - Ask **how their projects are organised** (one folder holding all of them, loose repos,
     a folder per client…). Assume no structure: everyone has their own.
   - Ask **what they want the brain folder called** inside each project (`brain/` by
     default; for `docs/` or `.brain/`, it's set with the `CLAUKIT_BRAIN_DIR` environment
     variable in their `settings.json`).
   - If they have the **inbox** plugin, offer to build the **project index**
     (`~/.claude/proyectos.yml`): walk the folders they described looking for repos and
     `brain/backlog.md`, show them the list you found so they can confirm or fix it, and
     write the file with a block per project (name, aliases, backlog path, code repo path).
     **If you're unsure about a path, ask before writing it.**
   - **Offer the shortcuts**: plugin commands always carry their plugin's name in front
     (`/sessions:save`), because Claude Code imposes it. Explain that in one line and ask if
     they want short prefix-free names. If they say yes, **run `/shortcuts`** and let that
     command do its job — don't replicate its conflict detection here.
   - **Ask about their language**: everything the kit writes (backlog sections, session
     files) comes out in English by default. If they'd rather have their own, set
     `CLAUKIT_LANG` in their `settings.json` (`es`, `fr`, `pt`…).
   - When you're done, tell them in one line what you created and where.

Be brief and concrete. This is a way in, not a manual: if they want the detail of a command,
let them run it and see.
