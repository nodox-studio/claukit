#!/bin/sh
# Copia ghostty-grid en ~/.local/bin. Idempotente: si ya está y es el mismo, no
# hace nada. Se ejecuta en cada /ventanas, así que al actualizar el plugin la
# copia del PATH se pone al día sola.
set -e

if [ "$(uname -s)" != "Darwin" ]; then
  echo "ERROR: ghostty-grid solo funciona en macOS (usa la API de Accesibilidad)."
  exit 1
fi

SRC="$(cd "$(dirname "$0")/.." && pwd)/bin/ghostty-grid"
DEST_DIR="$HOME/.local/bin"
DEST="$DEST_DIR/ghostty-grid"

[ -f "$SRC" ] || { echo "ERROR: no encuentro $SRC"; exit 1; }

mkdir -p "$DEST_DIR"
if ! cmp -s "$SRC" "$DEST"; then
  cp "$SRC" "$DEST"
  chmod +x "$DEST"
  echo "ghostty-grid instalado en $DEST"
fi

case ":$PATH:" in
  *":$DEST_DIR:"*) ;;
  *) echo "AVISO: $DEST_DIR no está en tu PATH; desde la terminal tendrás que llamarlo por su ruta." ;;
esac
