#!/usr/bin/env bash
# Detecta la raíz del proyecto y el MODO del brain, e imprime rutas + estado para /guarda.
# Raíz (walk-up sin cruzar $HOME, así ~/.claude nunca cuenta como proyecto):
#   1. Proyecto con marcador (brain/ .git/ .claude/) → su propia carpeta brain/.
#   2. Proyecto sin brain aún → se crea brain/ ahí (con scaffold mínimo).
#   3. Sin proyecto → ~/Documents.
# Modo:
#   - colaborativo: el brain tiene carpeta sesiones/ (scaffold colaborativo).
#     Las sesiones van DENTRO del repo, en brain/sesiones/<persona>/.
#   - solo: sin sesiones/ en el brain. Las sesiones van al ~/.claude local.
# El nombre de la carpeta del brain es configurable: no todo el mundo la llama "brain".
# Nombre legible del proyecto. El basename a secas no sirve: mucha gente tiene el repo en
# <Proyecto>/dev o <Proyecto>/src, y el backlog acababa titulándose "Backlog — dev".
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

BRAIN_DIR="${CLAUDE_KIT_BRAIN_DIR:-brain}"
ROOT=""
d="$PWD"
while [ "$d" != "/" ] && [ "$d" != "$HOME" ]; do
  if [ -d "$d/$BRAIN_DIR" ] || [ -d "$d/.git" ] || [ -d "$d/.claude" ]; then
    ROOT="$d"; break
  fi
  d=$(dirname "$d")
done
if [ -z "$ROOT" ]; then echo "SIN_PROYECTO"; echo "DIRECTORIO_ACTUAL: $PWD"; exit 0; fi
BRAIN="$ROOT/$BRAIN_DIR"
mkdir -p "$BRAIN" 2>/dev/null
BACKLOG="$BRAIN/backlog.md"
[ -f "$BACKLOG" ] || printf '# Backlog — %s\n\n## Does\n\n## Pendings\n\n## Decisiones\n' "$(nombre_proyecto "$ROOT")" > "$BACKLOG"

# Directorio de Claude Code para el home (codifica / y . como -)
PROJ="$HOME/.claude/projects/$(echo "$HOME" | sed 's/[\/.]/-/g')"
MEM="$PROJ/memory"
mkdir -p "$MEM" 2>/dev/null

if [ -d "$BRAIN/sesiones" ]; then
  MODE="colaborativo"
  PERSONA=$(git -C "$ROOT" config user.name 2>/dev/null | iconv -f UTF-8 -t ASCII//TRANSLIT 2>/dev/null | tr -d '[:punct:]' | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed 's/^-*//;s/-*$//')
  [ -z "$PERSONA" ] && PERSONA=$(whoami)
  SES="$BRAIN/sesiones/$PERSONA"
else
  MODE="solo"
  SES="$PROJ/sesiones"
fi
mkdir -p "$SES" 2>/dev/null

echo "MODO: $MODE"
[ "$MODE" = "colaborativo" ] && echo "PERSONA: $PERSONA"
echo "PROYECTO: $(nombre_proyecto "$ROOT")"
echo "PROYECTO_RUTA: $ROOT"
echo "BRAIN: $BRAIN"
echo "BACKLOG: $BACKLOG"
echo "SESIONES_DIR: $SES"
if [ "$MODE" = "colaborativo" ]; then
  echo "DECISIONES_DIR: $BRAIN/decisiones"
  echo "INDEX: $BRAIN/index.md"
fi
echo "MEMORY_DIR: $MEM"
echo "TIMESTAMP: $(date '+%Y-%m-%d %H:%M')"
echo "STAMP: $(date '+%Y-%m-%d_%H%M')"
echo "--- backlog actual ---"
cat "$BACKLOG" 2>/dev/null || echo "(vacío)"
if [ "$MODE" = "colaborativo" ]; then
  echo "--- decisiones existentes (para numerar la siguiente) ---"
  ls "$BRAIN/decisiones" 2>/dev/null | grep -v '^0000-' || echo "(ninguna)"
fi
echo "--- memorias *-retomar existentes ---"
ls "$MEM" 2>/dev/null | grep -i retomar || echo "(ninguna)"
exit 0
