---
description: Abre la bandeja de entrada global en una pestaña nueva, para dictar tareas de cualquier proyecto sin interrumpir esta sesión
allowed-tools: Bash(test:*), Bash(osascript:*), Bash(open:*)
---

Abre otra instancia de Claude Code en modo **bandeja de entrada global**, en una pestaña
nueva de la misma ventana de terminal. Allí se dictan tareas con el proyecto delante
("LNY: ...", "SEK: ...") y cada una cae en el `## Inbox` del backlog que le toca.

**Requiere macOS + Ghostty** (usa Cmd+T y permisos de Accesibilidad). En otro sistema o
terminal, dile al usuario que abra una pestaña él mismo y ejecute
`bash "${CLAUDE_PLUGIN_ROOT}/scripts/inbox.sh"`, y no intentes el osascript.

Sigue estos pasos exactamente, sin explicar nada entre medias:

1. Si YA estás dentro de la bandeja de entrada (tu prompt de arranque te lo dice), NO
   ejecutes nada: responde en una línea "Ya estás en la bandeja — dicta directamente" y
   para aquí.

2. Abre la pestaña y lanza la bandeja, con este comando **tal cual**:

```bash
osascript -e 'tell application "Ghostty" to activate' && sleep 0.3 && osascript -e 'tell application "System Events" to tell process "Ghostty" to keystroke "t" using {command down}' && sleep 0.8 && osascript -e "tell application \"System Events\" to tell process \"Ghostty\" to keystroke \"bash '${CLAUDE_PLUGIN_ROOT}/scripts/inbox.sh'\n\""
```

   ⚠️ **No metas los argumentos del usuario dentro del keystroke**, aunque haya pasado
   una primera tarea. Un keystroke se teclea literalmente en una terminal: cualquier
   comilla o `;` en ese texto se convertiría en un comando ejecutándose en la pestaña
   nueva. Si el usuario ha dictado algo, **pásaselo tú en el paso 4** diciéndole que lo
   repita en la bandeja, o déjalo estar: son dos segundos.

3. Si el osascript falla con un error de accesibilidad ("not allowed assistive access" o
   error 1002), ejecuta
   `open "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"`
   y di al usuario en una línea: "Activa Ghostty en Accesibilidad (panel abierto) y vuelve
   a lanzar /inbox". No hagas nada más.

4. Si todo fue bien, confirma con UNA sola línea: "📥 Bandeja abierta en la pestaña de al
   lado — dicta con el proyecto delante (LNY: ..., SEK: ...)" y **retoma exactamente lo que
   estabas haciendo antes**, como si no hubiera pasado nada.

La primera vez, la bandeja se ofrecerá a crear un índice de proyectos para no tener que
buscar el repo en cada dictado.
