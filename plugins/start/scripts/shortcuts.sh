#!/usr/bin/env bash
# Reports what a shortcut command would collide with, so the model can propose
# safe names and let the user pick. It NEVER writes anything: detection here,
# writing is the model's job after asking. Same split as the rest of the kit —
# see the /task command-injection finding in CHANGELOG 0.1.0.


# Output language for whatever the model writes. Defaults to English; users set
# CLAUKIT_LANG=es (or any language) in their settings to get their own.
echo "OUTPUT_LANGUAGE: ${CLAUKIT_LANG:-en}"

set -u

CLAUDE_DIR="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
CMD_DIR="$CLAUDE_DIR/commands"
PLUGIN_CACHE="$CLAUDE_DIR/plugins/cache"

echo "SHORTCUTS_DIR: $CMD_DIR"
[ -d "$CMD_DIR" ] && echo "EXISTS: yes" || echo "EXISTS: no"
echo

# Personal commands already there — these are the real collisions, because a
# personal command and a shortcut live in the same namespace.
echo "--- EXISTING_PERSONAL_SHORTCUTS ---"
if [ -d "$CMD_DIR" ] && ls "$CMD_DIR"/*.md >/dev/null 2>&1; then
  for f in "$CMD_DIR"/*.md; do
    n=$(basename "$f" .md)
    # A shortcut written by this kit is safe to overwrite; anything else is not.
    if grep -qE "Local prefix-free shortcut for the ClauKit|Atajo local sin prefijo del plugin" "$f" 2>/dev/null; then
      echo "  $n (ClauKit shortcut — safe to regenerate)"
    else
      echo "  $n (FOREIGN — don't touch without permission)"
    fi
  done
else
  echo "  (none)"
fi
echo

# Everything the installed plugins expose, with the namespaced name that always
# works and the bare name a shortcut would create.
echo "--- INSTALLED_PLUGIN_SKILLS ---"
if [ -d "$PLUGIN_CACHE" ]; then
  find "$PLUGIN_CACHE" -type d -name commands 2>/dev/null | sort | while read -r d; do
    # Walk up for the manifest instead of trusting the folder layout: the cache
    # nests plugins as <marketplace>/<plugin>/<version>/commands, but a plugin
    # loaded with --plugin-dir has no version level at all.
    plugin=""
    probe="$d"
    for _ in 1 2 3 4; do
      probe=$(dirname "$probe")
      if [ -f "$probe/.claude-plugin/plugin.json" ]; then
        plugin=$(sed -n 's/.*"name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
                 "$probe/.claude-plugin/plugin.json" | head -1)
        break
      fi
    done
    [ -n "$plugin" ] || plugin=$(basename "$(dirname "$d")")
    for f in "$d"/*.md; do
      [ -e "$f" ] || continue
      echo "  ${plugin}:$(basename "$f" .md)  →  shortcut would be /$(basename "$f" .md)"
    done
  done
else
  echo "  (no plugins in cache)"
fi
echo

echo "--- NOTE_FOR_THE_MODEL ---"
echo "Claude Code BUILT-IN commands cannot be listed from disk."
echo "Check them against the ones available in YOUR session before proposing"
echo "a name. A shortcut shadowing a built-in takes it away from the user."
