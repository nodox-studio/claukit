---
description: Muestra el backlog del proyecto actual, ayuda a elegir qué abordar y cierra lo que ya está hecho
argument-hint: [área o palabra clave para filtrar]
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/proyecto.sh":*), Bash(cat:*), Read, Edit
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/proyecto.sh" && echo "--- contenido ---" && cat "$(bash "${CLAUDE_PLUGIN_ROOT}/scripts/proyecto.sh" | sed -n 's/^BACKLOG: //p')" 2>/dev/null || echo "(vacío — aún no hay tareas)"`

Filtro del usuario: **$ARGUMENTS**

INSTRUCCIONES:

1. Si arriba pone `SIN_PROYECTO`, dilo en una línea y ofrece crear un backlog aquí.
   Nada más.

2. Di de qué proyecto es el backlog que muestras (nombre y ruta), para que no haya
   dudas de dónde se está mirando.

3. Lista las tareas pendientes, numeradas. Si llevan etiqueta de área (`[UX]`, `[DEV]`,
   `[SEO]`…), agrúpalas por etiqueta. Si el usuario ha pasado un filtro, muestra solo
   lo que encaje.

4. Las tareas que entraron por `/task` están en crudo al final del fichero, con su
   fecha: **colócalas en su sitio** (la sección que les toque, redactadas para que se
   entiendan solas) como parte de esta revisión.

5. Pregunta cuáles quiere abordar ahora. Las elegidas, pásalas a tu lista de pendientes
   o ejecútalas si son rápidas.

6. **Cierre de tareas** (lo haces tú, no hay comando aparte):
   - Cuando una tarea quede hecha, **elimínala del fichero**. No la marques ni la
     archives: si está hecha, fuera.
   - Si al revisar ves alguna que ya está claramente hecha, propón eliminarla.
   - Si el fichero se queda vacío, déjalo vacío; no lo borres.

7. Si el backlog está vacío, dilo en una línea y no hagas nada más.
