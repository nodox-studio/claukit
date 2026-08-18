#!/usr/bin/env bash
# Detects the current project root and where its brain lives.
#
# Imposes no folder layout: walks up from the current directory looking for
# project markers and stops before reaching $HOME (so ~/.claude never
# cuenta como proyecto). Si no encuentra nada, NO se inventa una ruta: imprime
# NO_PROJECT y quien llame decide (normalmente, preguntar al usuario).
#
# Configurable con variables de entorno:
#   CLAUKIT_BRAIN_DIR   nombre de la carpeta del brain dentro del proyecto
#                          (por defecto "brain"; p. ej. "docs" o ".brain")
#   CLAUKIT_MARKERS     markers that identify a project root,
#                          separados por espacios (por defecto: el brain, .git y .claude)
#
# Usage:  project.sh [--create]
#       --create  creates the brain and an empty backlog.md if missing

# Nombre legible del proyecto. El basename a secas no sirve: mucha gente tiene el repo en
# <Project>/dev or <Project>/src, and the backlog ended up titled "Backlog — dev".

# Output language for whatever the model writes. Defaults to English; users set
# CLAUKIT_LANG=es (or any language) in their settings to get their own.
echo "OUTPUT_LANGUAGE: ${CLAUKIT_LANG:-en}"

nombre_proyecto() {
  local ruta="$1" n p
  n="$(basename "$ruta")"
  case "$n" in
    dev|src|app|code|repo|main|trunk|www|site)
      p="$(basename "$(dirname "$ruta")")"
      [ -n "$p" ] && [ "$p" != "/" ] && [ "$p" != "." ] && n="$p" ;;
  esac
  echo "$n"
}

BRAIN_DIR="${CLAUKIT_BRAIN_DIR:-brain}"
MARKERS="${CLAUKIT_MARKERS:-$BRAIN_DIR .git .claude}"

ROOT=""
d="$PWD"
while [ "$d" != "/" ] && [ "$d" != "$HOME" ]; do
  for m in $MARKERS; do
    if [ -e "$d/$m" ]; then ROOT="$d"; break 2; fi
  done
  d=$(dirname "$d")
done

if [ -z "$ROOT" ]; then
  echo "NO_PROJECT"
  echo "CURRENT_DIR: $PWD"
  exit 0
fi

BRAIN="$ROOT/$BRAIN_DIR"
BACKLOG="$BRAIN/backlog.md"

if [ "${1:-}" = "--create" ]; then
  mkdir -p "$BRAIN" 2>/dev/null
  [ -f "$BACKLOG" ] || printf '# Backlog — %s\n\n## Does\n\n## Pendings\n\n## Decisiones\n' "$(nombre_proyecto "$ROOT")" > "$BACKLOG"
fi

echo "PROJECT_PATH: $ROOT"
echo "PROJECT: $(nombre_proyecto "$ROOT")"
echo "BRAIN: $BRAIN"
echo "BACKLOG: $BACKLOG"
[ -f "$BACKLOG" ] && echo "BACKLOG_EXISTS: si" || echo "BACKLOG_EXISTS: no"
exit 0
