# Changelog

## 0.2.0 — 2026-08-17

**El kit pasa a llamarse ClauKit** y absorbe los hooks de seguridad que vivían en un repo
aparte. Son el mismo producto, y estaban publicados como dos.

- **Nombre: `claude-kit` → `claukit`.** Se recupera la decisión del 29/04: el nombre no
  lleva "Claude" dentro, que es trademark de Anthropic. El repo se renombra y el
  marketplace también. Con él, las variables de entorno (`CLAUDE_KIT_*` → `CLAUKIT_*`) y
  la marca de bienvenida (`~/.claude/.claukit-bienvenida`). **No hay retrocompatibilidad**:
  quien lo tuviera instalado debe volver a añadir el marketplace.
- **Nuevo plugin `guard`**, séptimo del catálogo: los hooks de seguridad de
  `nodox-studio/claukit`, que era un repo suelto. Bloquea comandos destructivos, lectura de
  ficheros con secretos, `push --force` y paquetes maliciosos, typosquatted o con CVE
  conocido. Falla cerrado. Sus 31 tests siguen en verde tras la mudanza.
- El README ya no dice que el kit "no envía nada a ningún sitio": `guard` consulta OSV para
  los CVE. Viaja el nombre y la versión del paquete, y se apaga con `CLAUKIT_OFFLINE=1`.
- Documentada la instalación por terminal (`claude plugin install <plugin>@claukit
  --scope user`), que evita el menú de selección de scope.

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
