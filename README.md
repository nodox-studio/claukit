# ClauKit

*[Leer en español](README.es.md)*

Loose pieces for working with Claude Code on long projects, where the hard part isn't
writing code — it's **not losing the thread between sessions**.

One idea holds it together: **project state lives in markdown inside the repo itself**
(`brain/`), not in Claude's memory and not in the chat history. So it survives closing the
window, it reads fine without Claude in front of it, and git versions it like everything
else.

## Install

```
/plugin marketplace add nodox-studio/claukit
```

Then only what you want:

```
/plugin install start@claukit          # start here
/plugin install backlog@claukit
/plugin install sessions@claukit
/plugin install inbox@claukit
/plugin install figma-accounts@claukit
/plugin install voice@claukit
```

Every plugin is independent — you don't need all of them, or any particular order.

From the terminal, skipping the scope picker:

```
claude plugin install start@claukit --scope user
```

## What's inside

| Plugin | Type | Category | Entry points | What it does |
|---|---|---|---|---|
| **start** | command + hook | productivity | `/kit` `/shortcuts` | The guide: what each piece does, plus a guided first-run setup. Introduces itself once, on your first session. |
| **backlog** | command | productivity | `/task` `/backlog` | `/task` files a task without derailing what you're doing. `/backlog` reviews it with you, routes it, and clears what's done. |
| **sessions** | command | productivity | `/save` `/continue` | `/save` writes the session state and leaves a startup prompt. `/continue` picks it up days later, asks you the decisions left open, and continues. |
| **inbox** | command | productivity | `/inbox` | A separate window where you dictate tasks for *any* project, name first. Each lands in the right backlog. |
| **figma-accounts** | command | design | `/account` | With several Figma accounts connected, tells you which is active and pins the right one. Almost every "no edit access" is this. |
| **voice** | command | productivity | `/dictate` | Voice dictation with Whisper running locally, in a terminal pane. |
| **windows** | command | productivity | `/windows` | Lays out every Ghostty window in a grid on one monitor. |

### Short names

Claude Code **always** namespaces plugin commands as `plugin:command` — `/sessions:save`,
not `/save`. There is no flag to turn it off, and typing that prefix a dozen times a day
gets old fast.

Run **`/shortcuts`** and it writes prefix-free shortcuts into `~/.claude/commands/`, each one a
two-line file that delegates to the plugin skill. No logic duplicated, both names keep
working, no restart needed. It checks every name against your existing commands, the other
installed plugins, and Claude Code's built-ins first — a shortcut that shadows `/voice` or
`/resume` would take the built-in away from you.

Types follow the usual vocabulary: a **command** is invoked by you (`/something`), a **hook**
fires on a host event without being asked, a **skill** is a capability the model reaches for
on its own, and an **agent** is a subagent with its own system prompt.

## It doesn't assume how you work

No command assumes a folder layout. The project root is found by walking up from wherever
you are until it hits a marker (`brain/`, `.git/`, `.claude/`), and if it finds nothing it
**asks** instead of inventing a path.

Three environment variables, if your setup differs:

| Variable | Default | What it does |
|---|---|---|
| `CLAUKIT_BRAIN_DIR` | `brain` | Name of the brain folder inside the project (`docs`, `.brain`…). |
| `CLAUKIT_MARKERS` | `brain .git .claude` | What marks a project root. |
| `CLAUKIT_INDEX` | `~/.claude/proyectos.yml` | Where the project index used by `/inbox` lives. |

## What it does on your machine

Worth knowing before installing anything:

- **Writes inside your projects**: `brain/backlog.md` and, with the sessions plugin, the
  brain files. Nothing else.
- **Writes in `~/.claude/`**: the session log, the welcome marker (`.claukit-bienvenida`)
  and, if you accept it, the project index (`proyectos.yml`).
- **No telemetry.** Nothing you do is recorded or sent anywhere. Only two plugins make
  network requests, and neither carries your data:
  - `voice` downloads its installer from
    [`nodox-studio/claude-voice`](https://github.com/nodox-studio/claude-voice) the first
    time you use it. The command tells you, and you approve it.
    with `CLAUKIT_OFFLINE=1`.

  Without those two plugins, the kit makes no network requests at all.
- **Never rewrites a whole backlog**, only appends: another Claude session may be editing
  the same file at the same time.
- **No command deletes files.** `/backlog` does delete *lines* for finished tasks — that's
  its job — and always in plain sight.

## Requirements

- **Whole kit**: Claude Code. Scripts are bash/zsh (macOS and Linux).
- **`inbox` and `voice`**: macOS with [Ghostty](https://ghostty.org) — they open tabs and
  panes through AppleScript, and macOS will ask for Accessibility permission the first
  time. No other plugin depends on a particular terminal.

## Contributing

Every piece declares its category and type, ships documentation for **both** the user and
the LLM that installs it, and follows [Conventional Commits](https://www.conventionalcommits.org).
See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — use it, change it, redistribute it. See [LICENSE](LICENSE).

---

Built by [Nodox Studio](https://nodox.studio).

## The guard lives elsewhere now

The security hook that used to ship here is at
[nodox-studio/claukit-guard](https://github.com/nodox-studio/claukit-guard).

It blocks destructive commands, secret reads and malicious packages — which means it holds
lists of credential variable names, reverse-shell patterns and malicious domains, and runs on
every tool call. That is what the job requires, and it is also indistinguishable from a
credential harvester to a scanner. On a machine with an endpoint agent it will be flagged, and
**that is the agent doing its job, not a bug to work around.** It was split out so this repo
can be cloned on a managed device without carrying attack signatures along. Read its README
before installing it anywhere managed.
