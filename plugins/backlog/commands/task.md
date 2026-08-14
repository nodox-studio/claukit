---
description: Apunta una tarea en el backlog del proyecto actual sin interrumpir lo que estás haciendo
argument-hint: <la tarea>
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/apuntar.sh":*), Write
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/apuntar.sh" "$ARGUMENTS"`

Tarea dictada: **$ARGUMENTS**

La tarea **ya está guardada** por el script de arriba (lo hace él y no tú, para que no
se pierda si la sesión se corta). Solo tienes que rematar:

1. Si el bloque dice `SIN_PROYECTO`, no se ha podido deducir dónde vive el backlog
   porque este directorio no está dentro de ningún proyecto. Pregunta al usuario en UNA
   línea dónde quiere guardarlo, créalo ahí con la tarea dentro, y sigue. No te inventes
   una ruta ni la dejes caer en el home.

2. **NO te pongas a hacer la tarea ahora**, aunque sea rápida: el sentido de este comando
   es justamente no romper lo que se estaba haciendo.

3. Confirma en UNA sola línea: "📌 Anotado en el backlog: <resumen corto>".

4. **Retoma exactamente lo que estabas haciendo antes**, como si no hubiera pasado nada.

La tarea entra en crudo al final del fichero, con su fecha. Ya se coloca en su sitio al
revisar con `/backlog`.
