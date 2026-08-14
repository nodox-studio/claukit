# Claude Kit

Piezas sueltas para trabajar con Claude Code en proyectos largos, donde el problema no es
escribir código sino **no perder el hilo entre sesiones**.

La idea es una sola: **el estado del proyecto vive en markdown dentro del propio repo**
(`brain/`), no en la memoria de Claude ni en el historial del chat. Por eso sobrevive a
cerrar la ventana, se lee sin Claude delante y se versiona con git como el resto del código.

## Instalación

```
/plugin marketplace add nodox-studio/claude-kit
```

Y después, solo lo que te interese:

```
/plugin install inicio@claude-kit          # empieza por aquí
/plugin install backlog@claude-kit
/plugin install sesiones@claude-kit
/plugin install inbox@claude-kit
/plugin install figma-cuentas@claude-kit
/plugin install voz@claude-kit
```

Cada plugin es independiente: no hace falta instalarlos todos ni en un orden concreto.

## Qué hay dentro

| Plugin | Comandos | Para qué sirve |
|---|---|---|
| **inicio** | `/kit` | La guía: qué hace cada pieza y configuración inicial guiada. Se presenta solo la primera vez que arrancas una sesión. |
| **backlog** | `/task` `/backlog` | `/task` apunta una tarea sin cortarte lo que estás haciendo. `/backlog` la revisa contigo, la coloca en su sitio y borra lo que ya está hecho. |
| **sesiones** | `/guarda` `/retomar` | `/guarda` escribe el estado de la sesión y deja un prompt de arranque. `/retomar` lo recupera días después, te pregunta las decisiones que quedaron abiertas y sigue. |
| **inbox** | `/inbox` | Una ventana aparte donde dictas tareas de *cualquier* proyecto con el nombre delante. Cada una cae en el backlog que le toca. |
| **figma-cuentas** | `/figma-cuenta` | Con varias cuentas de Figma conectadas, dice cuál está activa y fija la correcta. Casi todos los "no edit access" son eso. |
| **voz** | `/voz` | Dictado por voz con Whisper en local, en un panel de la terminal. |

## No asume cómo trabajas

Ningún comando da por hecha una estructura de carpetas. La raíz del proyecto se detecta
subiendo desde donde estés hasta encontrar un marcador (`brain/`, `.git/`, `.claude/`), y
si no encuentra nada **pregunta** en vez de inventarse una ruta.

Dos variables de entorno, si tu organización es distinta:

| Variable | Por defecto | Qué hace |
|---|---|---|
| `CLAUDE_KIT_BRAIN_DIR` | `brain` | Nombre de la carpeta del brain dentro del proyecto (`docs`, `.brain`…). |
| `CLAUDE_KIT_MARKERS` | `brain .git .claude` | Qué marca una raíz de proyecto. |
| `CLAUDE_KIT_INDICE` | `~/.claude/proyectos.yml` | Dónde vive el índice de proyectos que usa `/inbox`. |

## Requisitos

- **Todo el kit**: Claude Code. Los scripts son bash/zsh (macOS y Linux).
- **`inbox` y `voz`**: macOS con [Ghostty](https://ghostty.org) — abren pestañas y paneles
  con AppleScript, y la primera vez macOS pedirá permiso de Accesibilidad para la terminal.
  El resto de plugins no dependen de ningún terminal concreto.

---

Hecho por [Nodox Studio](https://nodox.studio).
