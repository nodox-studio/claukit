# Contributing to ClauKit

ClauKit is a monorepo shaped like a marketplace: one repository, many independent plugins,
and users install only the pieces they want. Anything that ships here has to be
understandable by a stranger and by the model that installs it.

## The three requirements

No piece gets in without all three.

### 1. Declared identity

Every plugin states **what category** it belongs to and **what type** it is.

**Category** uses the vocabulary the Claude Code plugin catalog already uses — pick the
closest existing one rather than inventing a new label:

`automation` · `database` · `deployment` · `design` · `development` · `learning` ·
`migration` · `monitoring` · `productivity` · `security` · `testing`

**Type** describes what the piece actually is. The plugin manifest has no `type` field, so
it goes in `keywords` and in the plugin's README:

| Type | What it is | Who triggers it |
|---|---|---|
| `plugin` | The installable package that bundles everything below | — |
| `command` | A slash command | The user, explicitly |
| `hook` | Runs on a host event (`PreToolUse`, `SessionStart`…) | The host, automatically |
| `skill` | A capability the model reaches for when relevant | The model |
| `agent` | A subagent with its own system prompt and tools | The model or the user |
| `script` | Supporting executable with no interface of its own | Other pieces |
| `tool` | A function exposed to the model (MCP and similar) | The model |

A plugin usually combines several: `inicio` is a **command + hook**, `guard` is **hooks**.

### 2. Documentation for two readers

Every plugin ships a `README.md` covering both:

- **The user** — what it does, what it writes on their machine, requirements, how to
  uninstall it. Concrete, no marketing.
- **The LLM** — when to invoke it, what it expects, what it returns, what it must never do.
  This is not optional: a command whose model-facing contract is vague behaves differently
  every session.

Code is commented **for the LLM that will read it**, not only for humans: say why a branch
exists and what breaks if it is skipped, not what the line does.

### 3. Standard packaging

- **Commits** follow [Conventional Commits](https://www.conventionalcommits.org):
  `feat(scope): …`, `fix:`, `docs:`, `refactor:`, `ci:`, `chore:`. This is what lets tools
  derive changelogs and versions — it is not decoration.
- **Versions** follow [SemVer](https://semver.org). Breaking a command name or a variable
  is a major.
- **CHANGELOG.md** is updated in the same commit as the change it describes.
- **Manifests** must validate: `claude plugin validate .` before opening a PR.

## Adding a plugin

1. Create `plugins/<name>/` with at least a `.claude-plugin/plugin.json` and a `README.md`.
2. Register it in `.claude-plugin/marketplace.json` with `description`, `category`,
   `keywords`, `author`, `source` and `homepage`.
3. Never assume a folder layout. Resolve the project root by walking up for a marker, and
   **ask** when there is none — never fall back to a personal path.
4. Never rewrite a whole file another session might be editing. Append.
5. Keep it host-agnostic where you can: the Claude Code specifics belong in the packaging
   layer (`hooks.json`, `commands/`), not in the logic. Other agentic hosts are the plan.

## Testing

Run what applies before pushing. One exception, and it matters:

> ⚠️ **Do not run the `guard` test suite on a machine with an endpoint agent (EDR/XDR).**
> It hands the hook textbook attack signatures as strings — nothing is executed, but an
> endpoint agent reading process command lines cannot tell the difference, and it has
> already caused a host isolation. It is gated behind `CLAUKIT_ALLOW_GUARD_TESTS=1` and
> runs in CI. See [`plugins/guard/README.md`](plugins/guard/README.md).

## Language

Documentation and commits are written in **English**. A Spanish translation of the main
README lives in [`README.es.md`](README.es.md); other translations are welcome as
`README.<lang>.md`.
