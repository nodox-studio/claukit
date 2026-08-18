---
description: ✍️ NOTE a task into the current project's backlog without derailing what you're doing
argument-hint: <the task>
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/project.sh":*), Bash(cat:*), Write
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/project.sh" --create`

Dictated task: **$ARGUMENTS**

Write everything below in the language printed as `OUTPUT_LANGUAGE` above. If it says
`en`, write in English.

Above is this project's backlog path. File the task there:

1. If the block says `NO_PROJECT`, this directory isn't inside any project. Ask the user in
   ONE line where they want the backlog, create it there and carry on. Don't invent a path
   and don't let it land in their home directory.

2. Append the task to the `BACKLOG` file, in this format:

   `- [ ] YYYY-MM-DD HH:MM — <the task>`

   **By appending, never by rewriting the file**: another Claude session may be editing that
   same backlog right now, and a rewrite would wipe its work. Use a heredoc with a **quoted**
   delimiter, which expands nothing:

   ```
   cat >> "<backlog path>" << 'END'
   - [ ] 2026-01-31 09:15 — the task
   END
   ```

   ⚠️ **Never put the task text directly on a shell line** (not in `echo`, not in `printf`,
   not as an argument): if it contains quotes, `$` or backticks, whatever follows would be
   executed. Inside a quoted heredoc it's just text.

   You may reword it so it still makes sense a month from now, but don't invent scope or add
   tasks the user didn't mention.

3. **Do NOT start doing the task now**, even if it's quick: the whole point of this command
   is not breaking what was already in progress.

4. Confirm in ONE line: "📌 Noted in the backlog: <short summary>".

5. **Go back to exactly what you were doing**, as if nothing had happened.

The task lands raw at the end of the file. It gets filed properly when reviewed with
`/backlog`.
