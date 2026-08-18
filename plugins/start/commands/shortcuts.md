---
description: ⚡ SHORTCUTS — short names for the kit's commands, without the plugin prefix
argument-hint: [command name]  (empty = all of them)
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/shortcuts.sh":*), Read, Write
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/shortcuts.sh"`

Specific command requested: **$ARGUMENTS**

Write everything you say to the user in the language printed as `OUTPUT_LANGUAGE` above.

Claude Code **always** namespaces plugin commands as `plugin:command`, and there's no way to
turn it off. Typing `/sessions:continue` every time is slow and, when two commands from the
same plugin start alike, people pick the wrong one from the list.

A personal command in `~/.claude/commands/` carries **no prefix**. This command creates
those shortcuts: two-line files that **delegate** to the plugin skill. They duplicate no
logic, so when the plugin updates, the shortcut still works.

Do this:

1. **Read the report above.** It lists the shortcuts that already exist — marked as the
   kit's own (safe to regenerate) or **FOREIGN** (from somewhere else) — and the skills the
   installed plugins provide, with the name each shortcut would take.

2. **Check the built-ins.** The script can't list them from disk, so **check against the
   commands you can see in your own session**. A shortcut that shadows a built-in takes it
   away from the user: `/voice`, `/resume`, `/review`, `/init`, `/config` and friends are
   taken. If the natural name collides, propose an alternative — don't create it anyway.

3. **Ask before writing**, with a form (AskUserQuestion): which shortcuts they want and
   under what names. Recommend names that are **short and don't look alike**: if two
   commands from the same plugin start with the same letter, the user will end up confusing
   them when picking with the keyboard. If they passed a specific command in `$ARGUMENTS`,
   go only for that one.

4. **Write each shortcut** in the directory the report gives, in exactly this shape:

   ```markdown
   ---
   description: <VERB in caps> — <what it does, one line>
   argument-hint: <same as the original command, if any>
   ---

   Invoke the skill `<plugin>:<command>` with these arguments: $ARGUMENTS

   Local prefix-free shortcut for the ClauKit `<plugin>` plugin. Don't replicate its logic
   here: call the skill and follow its instructions to the letter.
   ```

   Start each description with a **different VERB in caps** (SAVE, OPEN, NOTE, REVIEW…):
   that's what the user reads at a glance in the list, and it's what stops them confusing
   two sibling commands.

5. **Never overwrite a shortcut marked FOREIGN** without telling the user and waiting for an
   answer. It may be a command of their own they've used for years.

6. When you're done, tell them the names they now have, and that these show up **without
   restarting**. The prefixed command still works: the shortcut doesn't replace it, it lives
   alongside.
