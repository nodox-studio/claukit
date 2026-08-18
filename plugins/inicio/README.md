# inicio

> **Type:** command + hook · **Category:** productivity · Part of [ClauKit](../../README.md)

The way in. Explains what each piece of the kit does, recommends which ones fit the way you
work, and walks you through the initial setup. It also introduces itself **once**, on your
first session after installing, so the kit doesn't sit there unexplained.

## Install

```
/plugin install inicio@claukit
```

## What you get

| Entry point | Type | What it does |
|---|---|---|
| `/kit` | command | The full guide: every piece, what it's for, and which ones suit you. |
| `/kit setup` | command | Guided setup — asks how you organise your projects and writes the config. |
| `/atajos` | command | Creates short, prefix-free shortcuts for the kit's commands. |
| welcome | hook (`SessionStart`) | Introduces the kit on your first session, then never again. |

## Shortcuts, and why you want them

Claude Code **always** namespaces plugin commands as `plugin:command` — there is no flag to
turn it off. So the sessions plugin's save command is `/sesiones:guarda`, and typing that
prefix every time is slow. Worse, two commands from the same plugin sit next to each other
in the picker with the distinguishing part at the end, which is exactly where you stop
reading. People pick the wrong one.

`/atajos` fixes it. A personal command in `~/.claude/commands/` carries **no prefix**, so it
writes two-line files there that **delegate** to the plugin skill:

```markdown
Invoca la skill `sesiones:guarda` pasándole estos argumentos: $ARGUMENTS
```

No logic is duplicated, so updating the plugin keeps the shortcut working. Both names stay
valid — the shortcut doesn't replace `sesiones:guarda`, it sits alongside it. And they show
up without restarting.

Before writing anything it reports what each name would collide with — your own commands,
other plugins — and checks the built-in commands against the live session, because those
can't be listed from disk. A shortcut that shadows `/voice` or `/resume` takes the built-in
away from you.

## What it writes on your machine

- `~/.claude/.claukit-bienvenida` — a timestamp marking that the welcome already happened.
  Delete it to see the introduction again.
- `~/.claude/proyectos.yml` — only if you run `/kit setup` and accept: the project index
  that `/inbox` routes with.
- `~/.claude/commands/<name>.md` — one small file per shortcut, only the ones you approve
  in `/atajos`. Delete a file and its shortcut is gone; the plugin command is untouched.

Nothing else, and nothing leaves your machine.

## For the LLM

**When to run:** the user asks what ClauKit is, what commands they have, or where to start.
The hook fires on its own — don't invoke it.

**Contract:**
- The command block prints the **plugins actually installed** and whether the project index
  exists. Read that. **Never describe a command that isn't listed there** — the user may
  have installed only part of the kit, and promising `/guarda` to someone without the
  `sesiones` plugin is a broken promise.
- Answer in the user's language, in 4–6 lines. This is an introduction, not a tutorial.
- Don't ask the user to configure anything unless they typed `setup`.

**Never:** write config files without the user saying yes, or assume a folder layout — see
the root-detection rules in [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Requirements

Claude Code. No external dependencies.

## Uninstall

```
/plugin uninstall inicio@claukit
```

Remove `~/.claude/.claukit-bienvenida` if you want a clean slate. `proyectos.yml` is shared
with `inbox` — leave it unless you're removing that too.
