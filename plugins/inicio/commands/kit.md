---
description: Guía de ClauKit: qué hace cada pieza, cuál te conviene y configuración inicial
argument-hint: [setup]  (vacío = solo la guía)
allowed-tools: Bash(ls:*), Bash(test:*), Bash(find:*), Read, Write
---
!`echo "PLUGINS INSTALADOS:"; ls "$HOME/.claude/plugins/cache" 2>/dev/null | sed 's/^/  /' || echo "  (no he podido leerlo)"; echo; echo "ÍNDICE DE PROYECTOS:"; test -f "$HOME/.claude/proyectos.yml" && echo "  sí — $HOME/.claude/proyectos.yml" || echo "  no existe todavía"`

Argumento: **$ARGUMENTS**

Eres la guía de entrada de **ClauKit**. El kit es un conjunto de piezas sueltas para
trabajar con Claude Code en proyectos largos, donde el problema no es escribir código
sino **no perder el hilo entre sesiones**. Cada pieza se instala por separado.

## Qué hay en el kit

| Pieza | Comandos | Para qué sirve |
|---|---|---|
| **backlog** | `/task` · `/backlog` | El backlog vive en markdown dentro del proyecto (`brain/backlog.md`). `/task` apunta una tarea sin cortarte lo que estás haciendo; `/backlog` la revisa contigo, la coloca y borra lo que ya está hecho. |
| **sesiones** | `/guarda` · `/retomar` | `/guarda` escribe el estado de la sesión en el proyecto y deja un prompt de arranque; `/retomar` lo recupera días después y sigue por donde ibas, preguntándote primero las decisiones que quedaron abiertas. |
| **inbox** | `/inbox` | Una ventana aparte donde dictas tareas de *cualquier* proyecto con el nombre delante. Cada una cae en el backlog que le toca, sin interrumpir la sesión en la que estabas. |
| **figma-cuentas** | `/figma-cuenta` | Si tienes varias cuentas de Figma conectadas, dice cuál está activa y fija la correcta. Evita el clásico "no edit access" que en realidad es la cuenta equivocada. |
| **voz** | `/voz` | Dictado por voz con Whisper en local, en un panel de la terminal. macOS + Ghostty. |

## Qué hacer ahora

1. **Mira arriba qué tiene instalado** y háblale solo de eso; menciona en una línea lo
   que le falta y por qué podría interesarle, sin insistir.

2. **Explícale el modelo mental en 3 líneas**, que es lo que de verdad hace falta
   entender: el estado del proyecto vive en **ficheros markdown dentro del propio
   repo** (`brain/`), no en la memoria de Claude ni en el chat. Por eso sobrevive a
   cerrar la ventana, se puede leer sin Claude y se versiona con git.

3. **Recomiéndale por dónde empezar** según lo que haga: si trabaja en un proyecto
   largo, `/guarda` al final de cada sesión es lo que más cambia las cosas. Si
   arranca ahora, `/task` a la primera cosa que se le ocurra.

4. **Si el argumento es `setup`** (o si te dice que sí a configurarlo), haz la
   configuración inicial **preguntando, sin asumir nada**:
   - Pregúntale **cómo tiene organizados sus proyectos** (una carpeta con todos
     dentro, repos sueltos, varias carpetas por cliente…). No des por hecha ninguna
     estructura: cada uno lo tiene a su manera.
   - Pregúntale **cómo quiere llamar a la carpeta del brain** dentro de cada proyecto
     (por defecto `brain/`; si prefiere `docs/` o `.brain/`, se fija con la variable
     de entorno `CLAUKIT_BRAIN_DIR` en su `settings.json`).
   - Si tiene el plugin **inbox**, ofrécele crear el **índice de proyectos**
     (`~/.claude/proyectos.yml`): recorre las carpetas que te haya dicho buscando
     repos y `brain/backlog.md`, enséñale la lista que has encontrado para que la
     valide o corrija, y escribe el fichero con un bloque por proyecto (nombre,
     alias, ruta del backlog, ruta del repo de código). **Si dudas de una ruta,
     pregunta antes de escribirla.**
   - **Ofrécele los atajos**: los comandos de plugin llevan siempre delante el nombre de
     su plugin (`/sesiones:guarda`), porque lo impone Claude Code. Explícaselo en una
     línea y pregúntale si quiere nombres cortos sin prefijo. Si dice que sí, **ejecuta
     `/atajos`** y deja que ese comando haga su trabajo — no repliques aquí su lógica de
     detección de conflictos.
   - Al terminar, dile en una línea qué has creado y dónde.

Sé breve y concreto. Esto es una guía de entrada, no un manual: si quiere el detalle de
un comando, que lo ejecute y lo vea.
