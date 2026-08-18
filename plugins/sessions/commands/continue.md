---
description: ▶️ OPEN a saved session and carry on where you left off
argument-hint: [number, keyword or teammate name]
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/continue.sh"), Read
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/continue.sh"`

User's filter/choice: **$ARGUMENTS**

Write everything below in the language printed as `OUTPUT_LANGUAGE` above. If it says
`en`, write in English.

Above are the **last 5 saved sessions** (most recent first) and the brain's `MODE`. Do this:

1. Present them as a short numbered list: `[n] Title — project · date`. The user should
   recognise theirs at a glance.

2. In collaborative mode, if there are sessions from other people, say so in one line
   ("there are also sessions from <names>"). If the user's argument is a teammate's name,
   list the ones in their `brain/sessions/<name>/` folder (with Read) and let them choose —
   picking up someone else's work is a legitimate use (holidays, handovers).

3. If the user passed a number or keyword, go straight to that one. Otherwise ask which they
   want to resume.

4. On choosing one: **read that session file in full** — its full path is in the
   `=== [n] /path/to/file.md ===` header (or build it from `SESSIONS_DIR`). ⚠️ the
   frontmatter `path:` is the PROJECT root, the session does NOT live there. Also read the
   `brain/backlog.md` at that path and its `*-resume.md` memory if there is one. In
   collaborative mode also read `brain/index.md` and the recent decisions
   (`brain/decisions/`) touching that session's areas. The **"Startup prompt" is for you
   (Claude): read it and run it yourself**, do NOT paste it at the user. Show them a 2-3
   line **`Recap:`** first (where it stalled + what's next), and **immediately after**, the
   questions. Always that order: recap → form.

5. **Open decisions** (the session's / backlog's `## Decisions` section) belong to the user,
   don't resolve them yourself.
   - **1-4 concise decisions** → send them as a **form** with AskUserQuestion (one question
     per decision, with its options; mark the recommended one "(Recommended)" and put it
     first).
   - **No open decisions** → start directly on the first pending item.
   - **Too many or too long** for a form → summarise in plain text and ask which to tackle.

6. Once the decisions are resolved (or if there were none), continue the work from that state.

7. If there are no sessions, say so in one line and do nothing else.
