#!/usr/bin/env bash
# Lists the last 5 saved sessions (most recent first).
# Detecta el modo igual que save.sh:
#   - collaborative (brain/sessions/ in the project): lists YOUR sessions from the repo
#     plus a summary of everyone else's.
#   - solo: lista las sesiones locales de ~/.claude (todas tus ventanas/proyectos).
# El nombre de la carpeta del brain es configurable: no todo el mundo la llama "brain".

# Output language for whatever the model writes. Defaults to English; users set
# CLAUKIT_LANG=es (or any language) in their settings to get their own.
echo "OUTPUT_LANGUAGE: ${CLAUKIT_LANG:-en}"

BRAIN_DIR="${CLAUKIT_BRAIN_DIR:-brain}"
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
  MODE="collaborative"
  PERSON=$(git -C "$ROOT" config user.name 2>/dev/null | iconv -f UTF-8 -t ASCII//TRANSLIT 2>/dev/null | tr -d '[:punct:]' | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed 's/^-*//;s/-*$//')
  [ -z "$PERSON" ] && PERSON=$(whoami)
  SES="$BRAIN/sesiones/$PERSON"
else
  MODE="solo"
  SES="$HOME/.claude/projects/$(echo "$HOME" | sed 's/[\/.]/-/g')/sesiones"
fi

echo "MODE: $MODE"
[ "$MODE" = "collaborative" ] && echo "PERSON: $PERSON"
echo "SESSIONS_DIR: $SES"
echo ""

N=$(find "$SES" -maxdepth 1 -name '*.md' -type f 2>/dev/null | wc -l | tr -d ' ')
if [ "$N" = "0" ]; then
  echo "(no saved sessions yet — use /save to create the first one)"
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

if [ "$MODE" = "collaborative" ]; then
  echo "--- sesiones de otras personas del equipo ---"
  FOUND=0
  for p in "$BRAIN/sesiones"/*/; do
    [ -d "$p" ] || continue
    name=$(basename "$p")
    [ "$name" = "$PERSON" ] && continue
    c=$(find "$p" -maxdepth 1 -name '*.md' -type f 2>/dev/null | wc -l | tr -d ' ')
    last=$(ls -1t "$p"/*.md 2>/dev/null | head -1)
    [ -n "$last" ] && echo "$name: $c sessions · latest: $(basename "$last")" && FOUND=1
  done
  [ "$FOUND" = "0" ] && echo "(ninguna)"
fi
exit 0
