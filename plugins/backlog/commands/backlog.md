---
description: 📋 REVIEW the project backlog, pick what to tackle, and clear what's done
argument-hint: [area or keyword to filter by]
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/project.sh":*), Bash(cat:*), Read, Edit
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/project.sh" && echo "--- contents ---" && cat "$(bash "${CLAUDE_PLUGIN_ROOT}/scripts/project.sh" | sed -n 's/^BACKLOG: //p')" 2>/dev/null || echo "(empty — no tasks yet)"`

User's filter: **$ARGUMENTS**

Write everything below in the language printed as `OUTPUT_LANGUAGE` above. If it says
`en`, write in English.

INSTRUCTIONS:

1. If the block above says `NO_PROJECT`, say so in one line and offer to create a backlog
   here. Nothing else.

2. Say which project's backlog you're showing (name and path), so there's no doubt about
   what's being looked at.

3. List the pending tasks, numbered. If they carry area tags (`[UX]`, `[DEV]`, `[SEO]`…),
   group them by tag. If the user passed a filter, show only what matches.

4. Tasks filed through `/task` sit raw at the end of the file with their timestamp: **put
   them where they belong** (the right section, reworded so they stand on their own) as part
   of this review.

5. Ask which ones they want to tackle now. Move the chosen ones to your todo list, or just
   do them if they're quick.

6. **Closing tasks** (you do this, there's no separate command):
   - When a task is done, **delete it from the file**. Don't tick it, don't archive it: done
     means gone.
   - If you spot one during the review that's clearly already done, offer to remove it.
   - If the file ends up empty, leave it empty; don't delete it.

7. If the backlog is empty, say so in one line and do nothing else.
