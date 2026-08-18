# voz

> **Type:** command · **Category:** productivity · Part of [ClauKit](../../README.md)

Voice dictation with [Whisper](https://github.com/openai/whisper) running **locally**, in a
terminal pane next to Claude. For the times when explaining something is three sentences
you'd rather say than type.

Not to be confused with Claude Code's built-in voice mode (`/voice`) — this one is a
separate tool with local transcription, which is why the command is `/dictate`.

## Install

```
/plugin install voice@claukit
```

## What you get

| Entry point | Type | What it does |
|---|---|---|
| `/dictate` | command | Opens the dictation tool in a Ghostty split. Sets itself up on first run. |

Transcription runs on your machine. Audio never leaves it.

## Network

**The first run downloads and executes an installer** from
[`nodox-studio/claude-voice`](https://github.com/nodox-studio/claude-voice). That is the
only network request this plugin makes, it happens once, and **you approve it explicitly**
— the command tells you before running it. After that, everything is local.

Installed under `~/.local`, so it needs no `sudo`.

## For the LLM

**When to run:** the user asks to dictate, or to talk instead of type.

**Contract:**
- **Warn before the first run.** Say in one line that step 1 downloads and runs an
  installer from GitHub, and let the user approve that execution. Never slip it in as an
  intermediate step of something else.
- Outside macOS + Ghostty: say so in one line and **run nothing**.
- Dictated text is pasted without auto-submitting — that's deliberate, so the user can fix
  transcription slips before sending. Don't "improve" it by sending automatically.

**Never:** ask for permissions beyond `osascript` and `open`. An earlier version requested
blanket `Bash(sh:*)`, which is permanent permission to run anything; that was cut on
purpose.

## Requirements

macOS with [Ghostty](https://ghostty.org). Uses AppleScript to open a split, so macOS will
ask for Accessibility permission the first time.

## Uninstall

```
/plugin uninstall voice@claukit
```

The dictation tool itself lives in `~/.local` — remove it separately if you don't want it.
