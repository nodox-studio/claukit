#!/usr/bin/env bash
# Reports what a shortcut command would collide with, so the model can propose
# safe names and let the user pick. It NEVER writes anything: detection here,
# writing is the model's job after asking. Same split as the rest of the kit —
# see the /task command-injection finding in CHANGELOG 0.1.0.

set -u

CLAUDE_DIR="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
CMD_DIR="$CLAUDE_DIR/commands"
PLUGIN_CACHE="$CLAUDE_DIR/plugins/cache"

echo "DIRECTORIO_ATAJOS: $CMD_DIR"
[ -d "$CMD_DIR" ] && echo "EXISTE: si" || echo "EXISTE: no"
echo

# Personal commands already there — these are the real collisions, because a
# personal command and a shortcut live in the same namespace.
echo "--- ATAJOS_PERSONALES_EXISTENTES ---"
if [ -d "$CMD_DIR" ] && ls "$CMD_DIR"/*.md >/dev/null 2>&1; then
  for f in "$CMD_DIR"/*.md; do
    n=$(basename "$f" .md)
    # A shortcut written by this kit is safe to overwrite; anything else is not.
    if grep -q "Atajo local sin prefijo del plugin" "$f" 2>/dev/null; then
      echo "  $n (atajo de ClauKit — se puede regenerar)"
    else
      echo "  $n (AJENO — no tocar sin permiso)"
    fi
  done
else
  echo "  (ninguno)"
fi
echo

# Everything the installed plugins expose, with the namespaced name that always
# works and the bare name a shortcut would create.
echo "--- SKILLS_DE_PLUGINS_INSTALADOS ---"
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
      echo "  ${plugin}:$(basename "$f" .md)  →  atajo sería /$(basename "$f" .md)"
    done
  done
else
  echo "  (no hay plugins en cache)"
fi
echo

echo "--- NOTA_PARA_EL_MODELO ---"
echo "Los comandos NATIVOS de Claude Code no se pueden listar desde disco."
echo "Compruébalos contra los que ves disponibles en TU sesión antes de proponer"
echo "un nombre. Un atajo que pise un nativo deja al usuario sin el nativo."
