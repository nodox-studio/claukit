---
description: Apunta una tarea en el backlog del proyecto actual sin interrumpir lo que estás haciendo
argument-hint: <la tarea>
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/proyecto.sh":*), Bash(cat:*), Write
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/proyecto.sh" --crear`

Tarea dictada: **$ARGUMENTS**

Arriba tienes la ruta del backlog de este proyecto. Apunta ahí la tarea:

1. Si el bloque dice `SIN_PROYECTO`, este directorio no está dentro de ningún proyecto.
   Pregunta al usuario en UNA línea dónde quiere el backlog, créalo ahí y sigue. No te
   inventes una ruta ni la dejes caer en el home.

2. Escribe la tarea al final del fichero `BACKLOG`, con este formato:

   `- [ ] AAAA-MM-DD HH:MM — <la tarea>`

   **Con append, nunca reescribiendo el fichero**: puede haber otra sesión de Claude
   editando ese mismo backlog a la vez, y una reescritura se llevaría su trabajo por
   delante. Usa un heredoc con el delimitador **entrecomillado**, que no expande nada:

   ```
   cat >> "<ruta del backlog>" << 'FIN'
   - [ ] 2026-01-31 09:15 — la tarea
   FIN
   ```

   ⚠️ **Nunca metas el texto de la tarea directamente en una línea de shell** (ni en
   `echo`, ni en `printf`, ni como argumento): si lleva comillas, `$` o backticks, se
   ejecutaría lo que venga detrás. Dentro del heredoc entrecomillado es solo texto.

   Puedes redactar la frase para que se entienda sola dentro de un mes, pero sin inventar
   alcance ni añadir tareas que el usuario no ha dicho.

3. **NO te pongas a hacer la tarea ahora**, aunque sea rápida: el sentido de este comando
   es justamente no romper lo que se estaba haciendo.

4. Confirma en UNA sola línea: "📌 Anotado en el backlog: <resumen corto>".

5. **Retoma exactamente lo que estabas haciendo antes**, como si no hubiera pasado nada.

La tarea entra en crudo al final del fichero. Ya se coloca en su sitio al revisar con
`/backlog`.
