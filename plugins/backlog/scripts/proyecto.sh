#!/usr/bin/env bash
# Detecta la raíz del proyecto actual y dónde vive su brain.
#
# No impone una organización de carpetas: sube desde el directorio actual buscando
# marcadores de proyecto y se para antes de llegar a $HOME (así ~/.claude nunca
# cuenta como proyecto). Si no encuentra nada, NO se inventa una ruta: imprime
# SIN_PROYECTO y quien llame decide (normalmente, preguntar al usuario).
#
# Configurable con variables de entorno:
#   CLAUDE_KIT_BRAIN_DIR   nombre de la carpeta del brain dentro del proyecto
#                          (por defecto "brain"; p. ej. "docs" o ".brain")
#   CLAUDE_KIT_MARKERS     marcadores que identifican una raíz de proyecto,
#                          separados por espacios (por defecto: el brain, .git y .claude)
#
# Uso:  proyecto.sh [--crear]
#       --crear  crea el brain y un backlog.md vacío si no existen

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
MARKERS="${CLAUDE_KIT_MARKERS:-$BRAIN_DIR .git .claude}"

ROOT=""
d="$PWD"
while [ "$d" != "/" ] && [ "$d" != "$HOME" ]; do
  for m in $MARKERS; do
    if [ -e "$d/$m" ]; then ROOT="$d"; break 2; fi
  done
  d=$(dirname "$d")
done

if [ -z "$ROOT" ]; then
  echo "SIN_PROYECTO"
  echo "DIRECTORIO_ACTUAL: $PWD"
  exit 0
fi

BRAIN="$ROOT/$BRAIN_DIR"
BACKLOG="$BRAIN/backlog.md"

if [ "$1" = "--crear" ]; then
  mkdir -p "$BRAIN" 2>/dev/null
  [ -f "$BACKLOG" ] || printf '# Backlog — %s\n\n## Does\n\n## Pendings\n\n## Decisiones\n' "$(nombre_proyecto "$ROOT")" > "$BACKLOG"
fi

echo "PROYECTO_RUTA: $ROOT"
echo "PROYECTO: $(nombre_proyecto "$ROOT")"
echo "BRAIN: $BRAIN"
echo "BACKLOG: $BACKLOG"
[ -f "$BACKLOG" ] && echo "BACKLOG_EXISTE: si" || echo "BACKLOG_EXISTE: no"
exit 0
