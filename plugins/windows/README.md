# windows

> **Type:** command · **Category:** productivity · Part of [ClauKit](../../README.md)

Lays out **every Ghostty window** in a grid on one monitor, in a single step. Built for the
case where you have several Claude Code sessions running in separate windows and want to see
all of them — and what each one is doing — at a glance.

It moves windows. It never touches the processes running inside them.

Window managers like Rectangle, or the tiling built into macOS 26, move **the focused
window**, one at a time. This takes all of them at once.

## Install

```
/plugin install windows@claukit
```

The first run copies `ghostty-grid` into `~/.local/bin`, so it also works from the terminal
and from a keyboard shortcut, with no Claude session open. No `sudo`, no dependencies: it is
a JXA script run by `osascript`, which ships with macOS.

## What you get

| Entry point | Type | What it does |
|---|---|---|
| `/windows` | command | Applies the last grid you used |
| `/windows 3x3` | command | An explicit grid — and remembers it |
| `/windows --pick` | command | Native dialog listing every grid with the resulting window size |
| `/windows --list` | command | Screens, windows, and the grid that would be applied |
| `ghostty-grid-watch start` | terminal | Keeps the grid: re-tiles on its own when you open, close, or drag a window |
| `ghostty-grid --pause` | terminal | Suspends the watcher so you can move a window and have it stay put (`--resume`, `--toggle`) |

`--watch` is deliberately **not** available through `/windows`: it never returns, and would
leave the Claude session hanging. Run it from a terminal, or load the LaunchAgent.

Other flags: `--auto`, `--align` / `--no-align`, `--only <text>`, `--display mac|external`,
`--gap`, `--margin`, `--min-width`, `--interval`, `--recalibrate`, `--status`, `--app <name>`.

## How it decides

Without arguments it reuses your last grid. With `--auto` it picks one from the window count
and the screen's aspect ratio, favouring width — a terminal reads better wide than tall.

There is also a floor on how narrow a window may get: columns are capped so that no window ends
up under **460 px**. On a 1512 pt laptop screen that means at most 3 columns, on a 1920 pt display
4, on an ultrawide as many as fit. Nine windows on the laptop used to give four columns of 378 px;
they now give 3×3 at 498 px. Adjust with `--min-width`, or override it entirely by asking for an
explicit grid — `windows 5x2` does what you asked, cap or no cap.

Windows are distributed **evenly across rows**: 7 windows in a 3×3 become 3/2/2, not 3/3/1
with a lone window stretched across the full width. `--align` keeps the exact grid instead.

They are sorted by title, ignoring the status symbol Claude Code puts in front. Without that,
every session changing state would reshuffle the whole grid.

## Monitors coming and going

The watcher re-reads the display configuration on every pass. Unplug the external monitor and
it falls back to the built-in one, measures that screen's insets, and re-tiles there; plug it
back in and everything returns. Changing the target with `-d mac` while it runs is picked up
the same way.

The failure mode this avoids is ugly: a watcher that resolved its monitor once at startup
keeps placing windows at coordinates that no longer exist, and macOS clamps them all into a
pile at the edge of the remaining screen.

While a change is being applied there is a window of one poll interval where a manual command
and the watcher overlap, and the manual one may report windows it could not move. State is
written before any window is touched, so both converge within a couple of seconds.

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
ghostty-grid-watch start              # keep the grid maintained
ghostty-grid-watch status|stop        # check on it, stop it
ghostty-grid --pause                  # move a window and have it stay put
```

For a keyboard shortcut, add a *Run shell script* action in Shortcuts.app pointing at
`$HOME/.local/bin/ghostty-grid` and bind a key to it. Global shortcuts cannot be created from
a script, so this step is manual.

To start the watcher with every terminal, add this to your `~/.zshrc`. The script is a
singleton, so opening seven windows does not start seven watchers:

```sh
[ -x "$HOME/.local/bin/ghostty-grid-watch" ] && "$HOME/.local/bin/ghostty-grid-watch" start --quiet
```

### Why not a LaunchAgent

That was the obvious answer and it does not work. A process started by launchd **does not
inherit Accessibility permission**, and rather than failing it hangs on the first call —
no error, no dialog, no log line. The agent shows as running and simply never does anything.
The permission has to be inherited from the terminal, which is why the watcher is started
from the shell.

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
