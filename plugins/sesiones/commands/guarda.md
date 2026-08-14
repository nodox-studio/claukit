---
description: Guarda el contexto de la sesión (brain + memoria) y genera un prompt de auto-arranque para retomarla luego
argument-hint: [nota o título opcional]
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/guarda.sh"), Read, Write, Edit
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/guarda.sh"`

Nota/título opcional del usuario: **$ARGUMENTS**

Vas a **guardar el contexto de esta sesión** para poder retomarla en otra ventana. Usa las rutas que ha impreso el bloque de arriba y fíjate en `MODO` (solo | colaborativo). Haz esto:

0. **Si el bloque dice `SIN_PROYECTO`**: este directorio no está dentro de ningún proyecto, así que no hay dónde guardar. Pregunta al usuario en una línea en qué carpeta quiere el brain de esta sesión, créalo ahí y continúa con normalidad. No te inventes una ruta.

1. **Título auto (1-4 palabras).** Infiere del contexto el proyecto o tema principal de la ventana, reconocible para el usuario (p.ej. "Atlas árbol arquitectura", no "Sesión de trabajo"). Si aún no hay nombre de proyecto, créalo tú breve. Si el usuario pasó una nota, úsala como pista. Genera también un `slug` en kebab-case.

2. **Backlog del proyecto** (`BACKLOG`). Edítalo:
   - Sección **## Does** — lo completado en esta sesión (bullets).
   - Sección **## Pendings** — lo que queda, como `- [ ]`. En MODO colaborativo, prefija cada tarea con su etiqueta de área: `[UX]`, `[UI]`, `[DEV]`, `[SEO]`, `[RESEARCH]`...
   - Sección **## Decisiones** — decisiones **abiertas** (pendientes del usuario), ESTRUCTURADAS, una por línea, con opciones y recomendación, para que `/retomar` pueda convertirlas en formulario. Formato: `- [ ] <pregunta> · opciones: <A (rec.)> / <B> / <C>`.
   Mantén lo que ya hubiera; añade/actualiza, no dupliques.
   **Rotación (control de contexto):** en `## Does` deja solo las entradas de las **3 últimas sesiones**; mueve las anteriores a `BRAIN/archivo.md` (créalo si no existe, mismo formato, más reciente arriba). Igual con los `- [x]` completados de Pendings que ya estén contados en Does. Las decisiones **cerradas** que sean reglas vivas ("no reabrir") se quedan; su narrativa larga puede irse al archivo.

3. **Contexto vivo.** Si existe `BRAIN/context.md`, actualiza sus secciones "Estado actual", "Próximo hito" y (si hubo decisiones nuevas) "Decisiones vivas" con 1 línea por decisión enlazando su ADR. Denso pero corto; actualiza también `updated` del frontmatter.

4. **Solo en MODO colaborativo — decisiones TOMADAS como ADR.** Cada decisión cerrada en esta sesión se convierte en un fichero en `DECISIONES_DIR`, numerado secuencialmente (mira la lista de decisiones existentes impresa arriba): `NNNN-<slug-corto>.md`. Usa la plantilla `0000-plantilla.md` de esa carpeta (frontmatter `type/estado/areas/owner/updated` + Contexto/Decisión/Consecuencias, máximo ~40 líneas). Enlaza siempre con **enlaces Markdown relativos**, nunca wikilinks.

5. **Memoria de retomar del proyecto.** Actualiza (o crea) `MEMORY_DIR/<proyecto>-retomar.md` con el estado en vivo (fecha absoluta + qué toca al volver), y su línea en `MEMORY.md`. Sigue el formato de las memorias que ya existen. No dupliques si ya hay una del proyecto: actualízala. (Esto es personal y local; se hace igual en ambos modos.)
   **Es una foto, no un diario:** contiene SOLO el estado actual (~30-40 líneas máx.) — lo de sesiones anteriores se SUSTITUYE, no se acumula debajo; la historia ya vive en el backlog/archivo y en git.

6. **Entrada en el log de sesiones.** Escribe un fichero nuevo `SESIONES_DIR/<STAMP>_<slug>.md` con este formato exacto (en MODO colaborativo incluye también `owner:` y `areas:` en el frontmatter, con `PERSONA` como owner):
   ```
   ---
   titulo: <título 1-4 palabras>
   proyecto: <slug del proyecto>
   ruta: <PROYECTO_RUTA>
   fecha: <TIMESTAMP>
   owner: <PERSONA — solo en colaborativo>
   areas: [<áreas tocadas — solo en colaborativo>]
   ---

   ## Contexto
   <3-6 líneas: en qué se estaba trabajando y por qué>

   ## Does
   <hecho en la sesión>

   ## Pendings
   <lo que queda>

   ## Decisiones
   <decisiones abiertas ESTRUCTURADAS: `- [ ] <pregunta> · opciones: <A (rec.)> / <B>`. Si no hay, escribe "(ninguna)".>

   ## Prompt de auto-arranque
   ```
   <prompt DIRIGIDO A CLAUDE (imperativo), pensado para que Claude lo lea y arranque solo: qué memorias leer, proyecto, rutas clave, estado, y los pasos a ejecutar. NO metas las decisiones abiertas dentro de la lista de pasos como texto; refiérete a ellas. Cierra SIEMPRE con esta línea literal:
   "Antes de tocar nada: si hay decisiones abiertas, muéstramelas como formulario (AskUserQuestion), una pregunta por decisión con sus opciones; si no hay, arranca directo. Solo pásalas a texto plano si son demasiado extensas para un formulario.">
   ```
   ```

7. **Solo en MODO colaborativo — índice y commit.**
   - Actualiza `INDEX` (`brain/index.md`): una línea por documento nuevo o movido (sesión, ADR, doc de área), con **enlace relativo** y un gancho de ≤10 palabras. No dupliques líneas; las sesiones viejas de la sección "Sesiones recientes" se rotan (máximo 5 por persona).
   - Sugiere al usuario commitear el brain (`git add brain/ && git commit`) para que el equipo lo vea. NO lo hagas tú sin su confirmación.

8. **Confirma en 1-2 líneas**: `💾 Guardado — <título>` + muéstrale el bloque del prompt de auto-arranque para que lo copie. Recuérdale que puede listar y retomar con `/retomar`.
