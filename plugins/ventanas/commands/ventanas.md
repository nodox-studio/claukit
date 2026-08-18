---
description: Reparte las ventanas de Ghostty en cuadrícula en un monitor
argument-hint: [3x3 | 4x2 | --pick | --list | --auto | --only <texto>]
allowed-tools: Bash(sh:*)
---

!`sh -c 'case "$1" in *--watch*) echo "GUARD: --watch se queda corriendo para siempre y dejaría esta sesión de Claude colgada esperando. Lánzalo desde la terminal: ghostty-grid --watch &";; *) sh "$0/scripts/install.sh" >/dev/null 2>&1 || sh "$0/scripts/install.sh"; "$HOME/.local/bin/ghostty-grid" $1;; esac' "${CLAUDE_PLUGIN_ROOT}" "$ARGUMENTS"`

Arriba está la salida de `ghostty-grid`, que **ya se ha ejecutado**. Dile al usuario en UNA
línea qué ha pasado. No vuelvas a lanzarlo ni añadas explicaciones, salvo que la salida sea
un error o empiece por `GUARD:`, en cuyo caso traslada el aviso tal cual.

**Requiere macOS + Ghostty**, y permiso de Accesibilidad para la terminal desde la que corre
Claude. Si la salida menciona "not allowed assistive access" o el error 1002, ejecuta
`open "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"` y dile
en una línea que active ahí Ghostty y repita. No hagas nada más.
