#!/usr/bin/env bash
# Se ejecuta al arrancar una sesión. La PRIMERA vez (y solo la primera) inyecta un
# contexto para que Claude presente el kit al usuario. Después no vuelve a hacer nada:
# un saludo repetido cada sesión sería ruido, no onboarding.
#
# Para volver a verlo:  rm ~/.claude/.claude-kit-bienvenida

MARCA="${CLAUDE_KIT_MARCA:-$HOME/.claude/.claude-kit-bienvenida}"

[ -f "$MARCA" ] && exit 0

mkdir -p "$(dirname "$MARCA")" 2>/dev/null
date '+%Y-%m-%d %H:%M' > "$MARCA" 2>/dev/null

cat << 'EOF'
[Claude Kit recién instalado — primera sesión]

Antes de nada, preséntate brevemente al usuario: acaba de instalar Claude Kit y aún no
sabe qué le ha entrado. En 4-6 líneas, en su idioma:

- Di qué comandos tiene disponibles AHORA MISMO (mira los que existen de verdad en esta
  sesión; puede haber instalado solo algunas piezas del kit) y para qué sirve cada uno,
  en una línea cada uno y en lenguaje llano.
- Recomiéndale por dónde empezar: `/task` para apuntar algo sin cortarse, y `/guarda`
  al terminar el día si tiene el plugin de sesiones.
- Dile que con `/kit` tiene la guía completa y la configuración inicial.

No lo hagas largo, no lo conviertas en un tutorial y no le pidas que configure nada
ahora. Después, atiende con normalidad lo que venga a hacer.
EOF

exit 0
