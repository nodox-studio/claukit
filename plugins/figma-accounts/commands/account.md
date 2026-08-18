---
description: 🎨 FIGMA account in use — diagnose which one is active and pin the right one
argument-hint: [context name]  (empty = diagnosis only)
allowed-tools: Bash(claude mcp list:*), Bash(cat:*), Read
---
!`claude mcp list 2>/dev/null | grep -iE "figma" || echo "no figma servers"`

Requested context: **$ARGUMENTS**

Write everything below in the language printed as `OUTPUT_LANGUAGE` above. If no such line
is printed, write in English.

Above are the connected Figma MCP servers. When there is **more than one** (typical if you
use a personal account and a work one), each carries its own OAuth session, and Claude can
end up writing through the wrong account without a word. This command exists so that
doesn't happen.

⚠️ **A "no edit access" is almost always the wrong account, not a file permission.**

INSTRUCTIONS:

1. **If there's only one Figma server**: call its `whoami`, say in one line which account is
   in use, and stop. There's nothing to choose.

2. **If there are several and the argument is empty**: call `whoami` on ALL of them and show
   a table with server, tool prefix (`mcp__<server>__*`), handle, email and plan. Change
   nothing. Finish by asking which one they want pinned.

3. **If there are several and an argument comes in**: match it to the right server (by
   server name, by email, or by whatever name the user gives that context) and **pin that
   account for the REST of the session**: from then on ALWAYS use that server's tool prefix
   for any Figma operation, read or write, and NEVER the other one. Verify with `whoami` and
   confirm in one line: "🎨 Figma active: <context> — <email>".

4. **If the chosen server fails to authenticate**, tell the user to run
   `claude mcp login <server>` (or `/mcp` inside Claude Code) and, in the browser, use
   **"Log in with a different account"** or a private window: otherwise the browser reuses
   the other account's session and reconnects the wrong one.

5. If the user has written down anywhere which account belongs to which project (a
   CLAUDE.md, a memory, the project brain), follow that instead of guessing.

STANDING RULE for the rest of the session: before the **first write** to a Figma file, check
with `whoami` that the active account is the one for this project's context.
