#!/usr/bin/env bash
# Apunta una tarea en el backlog del proyecto actual. Lo hace el script y no el modelo,
# para que la tarea quede guardada sí o sí, aunque la sesión se corte justo después.
#
# Siempre escribe con append al final del fichero: nunca reescribe el backlog, porque
# puede haber otra sesión de Claude editándolo a la vez. Ya lo reubicará /backlog.
#
# Uso: apuntar.sh "texto de la tarea"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEXTO="$*"

if [ -z "$TEXTO" ]; then
  echo "SIN_TEXTO"
  exit 0
fi

INFO="$("$HERE/proyecto.sh" --crear)"
echo "$INFO"

case "$INFO" in
  SIN_PROYECTO*) exit 0 ;;
esac

BACKLOG="$(echo "$INFO" | sed -n 's/^BACKLOG: //p')"
[ -n "$BACKLOG" ] || { echo "ERROR: no he podido resolver la ruta del backlog"; exit 0; }

printf -- '- [ ] %s — %s\n' "$(date '+%Y-%m-%d %H:%M')" "$TEXTO" >> "$BACKLOG"
echo "GUARDADO_EN: $BACKLOG"
exit 0
