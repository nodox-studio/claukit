---
description: Lista las últimas 5 sesiones guardadas con su título y te ayuda a retomar la que elijas
argument-hint: [nº, palabra clave o nombre de compañero]
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/retomar.sh"), Read
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/retomar.sh"`

Filtro/elección del usuario: **$ARGUMENTS**

Arriba están las **últimas 5 sesiones guardadas** (más reciente primero) y el `MODO` del brain. Haz esto:

1. Preséntalas como lista numerada breve: `[n] Título — proyecto · fecha`. Que el usuario reconozca de un vistazo cuál era.
2. En MODO colaborativo, si hay sesiones de otras personas, menciónalo en una línea al final ("también hay sesiones de <nombres>"). Si el argumento del usuario es el nombre de un compañero, lista las de su carpeta `brain/sesiones/<nombre>/` (con Read) y deja que elija — retomar el trabajo de otra persona es un uso legítimo (vacaciones, relevos).
3. Si el usuario pasó un número o palabra clave en el argumento, elige esa directamente. Si no, pregúntale cuál quiere retomar.
4. Al elegir una: **lee el fichero completo** de esa sesión — su ruta completa está en la cabecera `=== [n] /ruta/al/fichero.md ===` (o compónla con `SESIONES_DIR`); ⚠️ la `ruta:` del frontmatter es la raíz del PROYECTO, la sesión NO vive ahí. Lee también el `brain/backlog.md` de su `ruta` y su memoria `*-retomar.md` si existe. En MODO colaborativo lee además `brain/index.md` y las decisiones (`brain/decisiones/`) recientes que toquen las áreas de la sesión. El **"Prompt de auto-arranque" es para ti (Claude): léelo y ejecútalo tú en automático**, NO se lo pegues entero al usuario. Muéstrale primero un **`Recap:`** de 2-3 líneas (dónde se quedó + qué toca), y JUSTO DESPUÉS lanza las preguntas. Ese orden siempre: recap → formulario.
5. **Decisiones abiertas** (sección `## Decisiones` de la sesión / backlog): son para el usuario, no las resuelvas tú.
   - Si hay **1-4 decisiones concisas** → lánzalas como **formulario** con AskUserQuestion (una pregunta por decisión, con sus opciones; marca la recomendada con "(Recomendado)" primera).
   - Si **no hay** decisiones abiertas → arranca directo con el primer pendiente.
   - Si son **demasiadas o muy extensas** para un formulario → resúmelas en texto plano y pregúntale en abierto cuál abordar.
6. Tras resolver las decisiones (o si no había), continúa el trabajo desde ese estado.
7. Si no hay sesiones, dilo en una línea y no hagas nada más.
