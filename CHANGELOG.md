# Changelog

## 0.1.1 — 2026-08-14

- El nombre del proyecto ya no sale del `basename` a secas. En repos que viven en
  `<Proyecto>/dev` o `<Proyecto>/src` —bastante común— el backlog se titulaba
  "Backlog — dev". Ahora, si la carpeta se llama `dev`, `src`, `app`, `code`, `repo`,
  `main`, `trunk`, `www` o `site`, se usa el nombre del directorio padre.

## 0.1.0 — 2026-08-14

Primera versión. El kit sale de un entorno personal (`claude-setup`, que se instalaba
clonando el repo y enlazando symlinks) y pasa a ser un marketplace de plugins.

**Seis paquetes, instalables por separado:** `inicio` · `backlog` · `sesiones` · `inbox` ·
`figma-cuentas` · `voz`.

**Qué cambió al empaquetarlo:**

- Ningún comando asume ya una estructura de carpetas. La raíz del proyecto se detecta por
  marcadores y, si no hay ninguno, se pregunta en vez de caer en una ruta por defecto.
- El nombre de la carpeta del brain, los marcadores y la ubicación del índice de proyectos
  son configurables por variable de entorno.
- `/figma-cuenta` deja de asumir dos cuentas concretas: descubre los servidores MCP de
  Figma conectados, sean los que sean.
- Onboarding que se presenta una sola vez y mira qué comandos hay instalados de verdad.

**Seguridad**, antes de publicar:

- `/task` ya no interpola el texto de la tarea en una línea de shell. Una tarea con
  comillas o `;` ejecutaba lo que viniera detrás; ahora se escribe con heredoc
  entrecomillado.
- `/voz` pedía `Bash(sh:*)` y `Bash(zsh:*)`, que es permiso para ejecutar cualquier cosa.
  Ahora solo `osascript` y `open`, y su instalador remoto lo apruebas tú.
- `/inbox` ya no admite pasar la primera tarea como argumento: viajaba dentro de un
  keystroke de AppleScript, donde un `;` se habría convertido en un comando.
