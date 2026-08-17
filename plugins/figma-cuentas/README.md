# figma-cuentas

> **Type:** command · **Category:** design · Part of [ClauKit](../../README.md)

If you have more than one Figma account connected — a personal one and a work one — each
MCP server carries its own OAuth session, and Claude can end up writing through the wrong
account without saying a word.

Almost every mysterious *"no edit access"* is exactly that. This command tells you which
account is active and pins the right one for the rest of the session.

## Install

```
/plugin install figma-cuentas@claukit
```

## What you get

| Entry point | Type | What it does |
|---|---|---|
| `/figma-cuenta` | command | Diagnosis only: which Figma servers are connected and which one is active. |
| `/figma-cuenta <context>` | command | Pins that context as the account to use for the rest of the session. |

## What it writes on your machine

**Nothing.** It reads `claude mcp list` and holds the choice in the conversation. No files,
no config changes, no network calls of its own.

## For the LLM

**When to run:** before any Figma write, when the user mentions a permissions error, or
when they say which account they want to work with.

**Contract:**
- The `!` block lists the connected Figma MCP servers. With **one** server there's nothing
  to disambiguate — say so in a line and move on.
- With **several**, state which one is active before doing anything, and keep the pinned
  choice for the rest of the session.
- If the user pins a context, treat it as binding: use that server's tools and no other,
  even if another one would answer faster.
- Personal Access Tokens (`figd_…`) are not interchangeable with OAuth sessions. If a write
  fails with a permissions error, check the *account*, not the file.

**Never:** silently switch accounts mid-session, or retry a failed write through a
different server — that's how work ends up in the wrong file.

## Requirements

Claude Code with at least one Figma MCP server connected.

## Uninstall

```
/plugin uninstall figma-cuentas@claukit
```

Nothing to clean up — it never wrote anything.
