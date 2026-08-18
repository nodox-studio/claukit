---
description: 🎙️ DICTATE by voice with Whisper running locally, in a terminal pane
allowed-tools: Bash(osascript:*), Bash(open:*)
---

Opens the claude-voice dictation tool (Nodox) in a Ghostty split. If anything is missing it
sets itself up. Not to be confused with Claude Code's built-in voice mode (`/voice`).

Write anything you say to the user in the language set by `CLAUKIT_LANG`, defaulting to
English.

**Requires macOS + Ghostty.** On anything else, say so in one line and run nothing.

⚠️ **On first run, step 1 downloads and executes an install script** from
`github.com/nodox-studio/claude-voice`. Before launching it, tell the user in one line that
this is what's about to happen and **let them approve that execution** — don't slip it in as
a routine step. If it's already installed the script downloads nothing and finishes in under
a second.

Follow these steps exactly, without explaining anything in between:

1. Run this bash (idempotent setup: under 1 second if everything is installed; otherwise it
   installs what's needed without asking):

```bash
sh -c 'REPO="$(cat "$HOME/.config/voice-prompt/repo" 2>/dev/null)"; if [ -f "$REPO/setup.sh" ]; then zsh "$REPO/setup.sh"; else curl -LsSf https://raw.githubusercontent.com/nodox-studio/claude-voice/main/setup.sh | zsh; fi'
```

2. If step 1 finished cleanly, open the split with the tool:

```bash
osascript -e 'tell application "Ghostty" to activate' && sleep 0.3 && osascript -e 'tell application "System Events" to tell process "Ghostty" to keystroke "d" using {command down}' && sleep 0.6 && osascript -e 'tell application "System Events" to tell process "Ghostty" to keystroke "voice\n"'
```

3. If the osascript in step 2 fails with an accessibility error ("not allowed assistive
   access" or error 1002), run
   `open "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"`
   and tell the user in one line: "Enable Ghostty under Accessibility (panel is open) and
   run /dictate again." Do nothing else.

4. If all went well, confirm in a single line: "🎙 Voice open in the right pane — it's
   already recording: speak and press Enter." If step 1 installed something for the first
   time, add: "The first recording will ask for microphone permission (macOS dialog)."
