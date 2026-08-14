#!/usr/bin/env bash
# Lista las últimas 5 sesiones guardadas (más reciente primero).
# Detecta el modo igual que guarda.sh:
#   - colaborativo (brain/sesiones/ en el proyecto): lista TUS sesiones del repo
#     y un resumen de las de los demás.
#   - solo: lista las sesiones locales de ~/.claude (todas tus ventanas/proyectos).
# El nombre de la carpeta del brain es configurable: no todo el mundo la llama "brain".
BRAIN_DIR="${CLAUDE_KIT_BRAIN_DIR:-brain}"
ROOT=""
d="$PWD"
while [ "$d" != "/" ] && [ "$d" != "$HOME" ]; do
  if [ -d "$d/$BRAIN_DIR" ] || [ -d "$d/.git" ] || [ -d "$d/.claude" ]; then
    ROOT="$d"; break
  fi
  d=$(dirname "$d")
done

BRAIN="$ROOT/$BRAIN_DIR"
if [ -n "$ROOT" ] && [ -d "$BRAIN/sesiones" ]; then
  MODE="colaborativo"
  PERSONA=$(git -C "$ROOT" config user.name 2>/dev/null | iconv -f UTF-8 -t ASCII//TRANSLIT 2>/dev/null | tr -d '[:punct:]' | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed 's/^-*//;s/-*$//')
  [ -z "$PERSONA" ] && PERSONA=$(whoami)
  SES="$BRAIN/sesiones/$PERSONA"
else
  MODE="solo"
  SES="$HOME/.claude/projects/$(echo "$HOME" | sed 's/[\/.]/-/g')/sesiones"
fi

echo "MODO: $MODE"
[ "$MODE" = "colaborativo" ] && echo "PERSONA: $PERSONA"
echo "SESIONES_DIR: $SES"
echo ""

N=$(find "$SES" -maxdepth 1 -name '*.md' -type f 2>/dev/null | wc -l | tr -d ' ')
if [ "$N" = "0" ]; then
  echo "(sin sesiones guardadas todavía — usa /guarda para crear la primera)"
else
  i=0
  for f in $(ls -1t "$SES"/*.md 2>/dev/null); do
    i=$((i+1))
    [ $i -gt 5 ] && break
    echo "=== [$i] $f ==="
    grep -E '^(titulo|proyecto|ruta|fecha|owner):' "$f"
    echo
  done
fi

if [ "$MODE" = "colaborativo" ]; then
  echo "--- sesiones de otras personas del equipo ---"
  FOUND=0
  for p in "$BRAIN/sesiones"/*/; do
    [ -d "$p" ] || continue
    name=$(basename "$p")
    [ "$name" = "$PERSONA" ] && continue
    c=$(find "$p" -maxdepth 1 -name '*.md' -type f 2>/dev/null | wc -l | tr -d ' ')
    last=$(ls -1t "$p"/*.md 2>/dev/null | head -1)
    [ -n "$last" ] && echo "$name: $c sesiones · última: $(basename "$last")" && FOUND=1
  done
  [ "$FOUND" = "0" ] && echo "(ninguna)"
fi
exit 0
