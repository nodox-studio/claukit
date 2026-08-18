#!/usr/bin/env bash
# Detects the project root and the brain MODE, printing paths + state for /save.
# Root (walk-up without crossing $HOME, so ~/.claude never counts as a project):
#   1. Proyecto con marcador (brain/ .git/ .claude/) → su propia carpeta brain/.
#   2. Project without a brain yet → brain/ is created there (minimal scaffold).
#   3. Sin proyecto → ~/Documents.
# Modo:
#   - collaborative: el brain tiene carpeta sesiones/ (collaborative scaffold).
#     Las sesiones van DENTRO del repo, en brain/sesiones/<persona>/.
#   - solo: sin sesiones/ en el brain. Las sesiones van al ~/.claude local.
# El nombre de la carpeta del brain es configurable: no todo el mundo la llama "brain".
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
ROOT=""
d="$PWD"
while [ "$d" != "/" ] && [ "$d" != "$HOME" ]; do
  if [ -d "$d/$BRAIN_DIR" ] || [ -d "$d/.git" ] || [ -d "$d/.claude" ]; then
    ROOT="$d"; break
  fi
  d=$(dirname "$d")
done
if [ -z "$ROOT" ]; then echo "NO_PROJECT"; echo "CURRENT_DIR: $PWD"; exit 0; fi
BRAIN="$ROOT/$BRAIN_DIR"
mkdir -p "$BRAIN" 2>/dev/null
BACKLOG="$BRAIN/backlog.md"
[ -f "$BACKLOG" ] || printf '# Backlog — %s\n\n## Does\n\n## Pendings\n\n## Decisiones\n' "$(nombre_proyecto "$ROOT")" > "$BACKLOG"

# Directorio de Claude Code para el home (codifica / y . como -)
PROJ="$HOME/.claude/projects/$(echo "$HOME" | sed 's/[\/.]/-/g')"
MEM="$PROJ/memory"
mkdir -p "$MEM" 2>/dev/null

if [ -d "$BRAIN/sesiones" ]; then
  MODE="collaborative"
  PERSON=$(git -C "$ROOT" config user.name 2>/dev/null | iconv -f UTF-8 -t ASCII//TRANSLIT 2>/dev/null | tr -d '[:punct:]' | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed 's/^-*//;s/-*$//')
  [ -z "$PERSON" ] && PERSON=$(whoami)
  SES="$BRAIN/sesiones/$PERSON"
else
  MODE="solo"
  SES="$PROJ/sesiones"
fi
mkdir -p "$SES" 2>/dev/null

echo "MODE: $MODE"
[ "$MODE" = "collaborative" ] && echo "PERSON: $PERSON"
echo "PROJECT: $(nombre_proyecto "$ROOT")"
echo "PROJECT_PATH: $ROOT"
echo "BRAIN: $BRAIN"
echo "BACKLOG: $BACKLOG"
echo "SESSIONS_DIR: $SES"
if [ "$MODE" = "collaborative" ]; then
  echo "DECISIONS_DIR: $BRAIN/decisiones"
  echo "INDEX: $BRAIN/index.md"
fi
echo "MEMORY_DIR: $MEM"
echo "TIMESTAMP: $(date '+%Y-%m-%d %H:%M')"
echo "STAMP: $(date '+%Y-%m-%d_%H%M')"
echo "--- backlog actual ---"
cat "$BACKLOG" 2>/dev/null || echo "(empty)"
if [ "$MODE" = "collaborative" ]; then
  echo "--- decisiones existentes (para numerar la siguiente) ---"
  ls "$BRAIN/decisiones" 2>/dev/null | grep -v '^0000-' || echo "(ninguna)"
fi
echo "--- memorias *-retomar existentes ---"
ls "$MEM" 2>/dev/null | grep -i retomar || echo "(ninguna)"
exit 0
