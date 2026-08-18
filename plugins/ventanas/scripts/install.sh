#!/bin/sh
# Copia ghostty-grid en ~/.local/bin. Idempotente: si ya está y es el mismo, no
# hace nada. Se ejecuta en cada /ventanas, así que al actualizar el plugin la
# copia del PATH se pone al día sola.
set -e

if [ "$(uname -s)" != "Darwin" ]; then
  echo "ERROR: ghostty-grid solo funciona en macOS (usa la API de Accesibilidad)."
  exit 1
fi

BIN_DIR="$(cd "$(dirname "$0")/.." && pwd)/bin"
DEST_DIR="$HOME/.local/bin"

mkdir -p "$DEST_DIR" "$HOME/.config/ghostty-grid"
for f in ghostty-grid ghostty-grid-watch; do
  [ -f "$BIN_DIR/$f" ] || { echo "ERROR: no encuentro $BIN_DIR/$f"; exit 1; }
  if ! cmp -s "$BIN_DIR/$f" "$DEST_DIR/$f"; then
    cp "$BIN_DIR/$f" "$DEST_DIR/$f"
    chmod +x "$DEST_DIR/$f"
    echo "$f instalado en $DEST_DIR/$f"
  fi
done

case ":$PATH:" in
  *":$DEST_DIR:"*) ;;
  *) echo "AVISO: $DEST_DIR no está en tu PATH; desde la terminal tendrás que llamarlo por su ruta." ;;
esac
