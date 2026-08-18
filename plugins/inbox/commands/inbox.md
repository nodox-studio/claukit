---
description: 📥 INBOX in a separate window, to dictate tasks for any project without interrupting this session
allowed-tools: Bash(test:*), Bash(osascript:*), Bash(open:*)
---

Opens another Claude Code instance in **global inbox** mode, in a new tab of the same
terminal window. There you dictate tasks with the project name first ("LNY: ...",
"SEK: ...") and each one lands in the `## Inbox` of the backlog it belongs to.

Write anything you say to the user in the language set by `CLAUKIT_LANG`, defaulting to
English.

**Requires macOS + Ghostty** (uses Cmd+T and Accessibility permissions). On any other system
or terminal, tell the user to open a tab themselves and run
`bash "${CLAUDE_PLUGIN_ROOT}/scripts/inbox.sh"`, and don't attempt the osascript.

Follow these steps exactly, without explaining anything in between:

1. If you're ALREADY inside the inbox (your startup prompt says so), run NOTHING: reply in
   one line "You're already in the inbox — just dictate" and stop here.

2. Open the tab and launch the inbox, with this command **exactly as it is**:

```bash
osascript -e 'tell application "Ghostty" to activate' && sleep 0.3 && osascript -e 'tell application "System Events" to tell process "Ghostty" to keystroke "t" using {command down}' && sleep 0.8 && osascript -e "tell application \"System Events\" to tell process \"Ghostty\" to keystroke \"bash '${CLAUDE_PLUGIN_ROOT}/scripts/inbox.sh'\n\""
```

   ⚠️ **Don't put the user's arguments inside the keystroke**, even if they passed a first
   task. A keystroke is typed literally into a terminal: any quote or `;` in that text would
   become a command running in the new tab. If the user dictated something, **hand it over
   in step 4** by asking them to repeat it in the inbox, or just let it go: it's two seconds.

3. If the osascript fails with an accessibility error ("not allowed assistive access" or
   error 1002), run
   `open "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"`
   and tell the user in one line: "Enable Ghostty under Accessibility (panel is open) and
   run /inbox again". Do nothing else.

4. If all went well, confirm in ONE line: "📥 Inbox open in the next tab — dictate with the
   project name first (LNY: ..., SEK: ...)" and **go back to exactly what you were doing**,
   as if nothing had happened.

On first run, the inbox offers to build a project index so it doesn't have to hunt for the
repo on every dictation.
