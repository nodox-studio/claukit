# ventanas

> **Type:** command · **Category:** productivity · Part of [ClauKit](../../README.md)

Lays out **every Ghostty window** in a grid on one monitor, in a single step. Built for the
case where you have several Claude Code sessions running in separate windows and want to see
all of them — and what each one is doing — at a glance.

It moves windows. It never touches the processes running inside them.

Window managers like Rectangle, or the tiling built into macOS 26, move **the focused
window**, one at a time. This takes all of them at once.

## Install

```
/plugin install ventanas@claukit
```

The first run copies `ghostty-grid` into `~/.local/bin`, so it also works from the terminal
and from a keyboard shortcut, with no Claude session open. No `sudo`, no dependencies: it is
a JXA script run by `osascript`, which ships with macOS.

## What you get

| Entry point | Type | What it does |
|---|---|---|
| `/ventanas` | command | Applies the last grid you used |
| `/ventanas 3x3` | command | An explicit grid — and remembers it |
| `/ventanas --pick` | command | Native dialog listing every grid with the resulting window size |
| `/ventanas --list` | command | Screens, windows, and the grid that would be applied |
| `ghostty-grid --watch` | terminal | Watches and re-tiles on its own when you open, close, or drag a window |

`--watch` is deliberately **not** available through `/ventanas`: it never returns, and would
leave the Claude session hanging. Run it from a terminal, or load the LaunchAgent.

Other flags: `--auto`, `--align` / `--no-align`, `--only <text>`, `--display mac|external`,
`--gap`, `--margin`, `--interval`, `--recalibrate`, `--app <name>`.

## How it decides

Without arguments it reuses your last grid. With `--auto` it picks one from the window count
and the screen's aspect ratio, favouring width — a terminal reads better wide than tall.

Windows are distributed **evenly across rows**: 7 windows in a 3×3 become 3/2/2, not 3/3/1
with a lone window stretched across the full width. `--align` keeps the exact grid instead.

They are sorted by title, ignoring the status symbol Claude Code puts in front. Without that,
every session changing state would reshuffle the whole grid.

## State

`~/.config/ghostty-grid/state.json` — grid, monitor, gaps, and the measured insets per screen.

Nothing about the windows themselves is stored: every run reads what is on screen at that
moment. Open a window and it joins the next run; close one and the rest reflow.

## Permissions and network

Needs **Accessibility** permission for the terminal Claude runs in (macOS asks once, the same
prompt Rectangle or VoiceOver trigger). It makes **no network requests** whatsoever.

## Run it without Claude

```sh
ghostty-grid 3x3                      # from any terminal
ghostty-grid --watch &                # keep it tiled in the background
```

For a keyboard shortcut, add a *Run shell script* action in Shortcuts.app pointing at
`$HOME/.local/bin/ghostty-grid` and bind a key to it. Global shortcuts cannot be created from
a script, so this step is manual.

To keep `--watch` running across reboots, there is a LaunchAgent template in
[`scripts/com.nodox.ghostty-grid.plist`](scripts/com.nodox.ghostty-grid.plist).

## For the LLM

**When to run:** the user asks to tile, arrange, split, or lay out their terminal windows.

**Contract:**
- The command **already ran** by the time you read its output. Do not run it again.
- Report the result in **one line**. Do not explain the grid maths.
- If the output starts with `GUARD:`, pass that warning through verbatim.
- On an accessibility error (`not allowed assistive access`, error 1002), open the
  Accessibility pane and say so in one line. Nothing else.
- **macOS only.** On any other platform, say so in one line and run nothing.

**Do not** offer to install a window manager, edit the user's Ghostty config, or launch
`--watch` through the command.
