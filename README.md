# ClauKit

Piezas sueltas para trabajar con Claude Code en proyectos largos, donde el problema no es
escribir código sino **no perder el hilo entre sesiones**.

La idea es una sola: **el estado del proyecto vive en markdown dentro del propio repo**
(`brain/`), no en la memoria de Claude ni en el historial del chat. Por eso sobrevive a
cerrar la ventana, se lee sin Claude delante y se versiona con git como el resto del código.

## Instalación

```
/plugin marketplace add nodox-studio/claukit
```

Y después, solo lo que te interese:

```
/plugin install inicio@claukit          # empieza por aquí
/plugin install backlog@claukit
/plugin install sesiones@claukit
/plugin install inbox@claukit
/plugin install figma-cuentas@claukit
/plugin install voz@claukit
/plugin install guard@claukit
```

Cada plugin es independiente: no hace falta instalarlos todos ni en un orden concreto.

Desde la terminal, sin abrir el menú de selección:

```
claude plugin install inicio@claukit --scope user
```

## Qué hay dentro

| Plugin | Comandos | Para qué sirve |
|---|---|---|
| **inicio** | `/kit` | La guía: qué hace cada pieza y configuración inicial guiada. Se presenta solo la primera vez que arrancas una sesión. |
| **backlog** | `/task` `/backlog` | `/task` apunta una tarea sin cortarte lo que estás haciendo. `/backlog` la revisa contigo, la coloca en su sitio y borra lo que ya está hecho. |
| **sesiones** | `/guarda` `/retomar` | `/guarda` escribe el estado de la sesión y deja un prompt de arranque. `/retomar` lo recupera días después, te pregunta las decisiones que quedaron abiertas y sigue. |
| **inbox** | `/inbox` | Una ventana aparte donde dictas tareas de *cualquier* proyecto con el nombre delante. Cada una cae en el backlog que le toca. |
| **figma-cuentas** | `/figma-cuenta` | Con varias cuentas de Figma conectadas, dice cuál está activa y fija la correcta. Casi todos los "no edit access" son eso. |
| **voz** | `/voz` | Dictado por voz con Whisper en local, en un panel de la terminal. |
| **guard** | — (hooks) | La red de seguridad. Bloquea comandos destructivos, lectura de ficheros con secretos, `push --force` y paquetes maliciosos o con CVE conocido, antes de que se ejecuten. Falla cerrado. Ver [su README](plugins/guard/README.md). |

## No asume cómo trabajas

Ningún comando da por hecha una estructura de carpetas. La raíz del proyecto se detecta
subiendo desde donde estés hasta encontrar un marcador (`brain/`, `.git/`, `.claude/`), y
si no encuentra nada **pregunta** en vez de inventarse una ruta.

Tres variables de entorno, si tu organización es distinta:

| Variable | Por defecto | Qué hace |
|---|---|---|
| `CLAUKIT_BRAIN_DIR` | `brain` | Nombre de la carpeta del brain dentro del proyecto (`docs`, `.brain`…). |
| `CLAUKIT_MARKERS` | `brain .git .claude` | Qué marca una raíz de proyecto. |
| `CLAUKIT_INDICE` | `~/.claude/proyectos.yml` | Dónde vive el índice de proyectos que usa `/inbox`. |

## Qué hace en tu máquina

Conviene saberlo antes de instalar nada:

- **Escribe dentro de tus proyectos**: `brain/backlog.md` y, con el plugin de sesiones, los
  ficheros del brain. Nada más.
- **Escribe en `~/.claude/`**: el registro de sesiones, la marca de bienvenida
  (`.claukit-bienvenida`) y, si lo aceptas, el índice de proyectos (`proyectos.yml`).
- **No hay telemetría.** Nada de lo que haces se registra ni se envía. Solo dos plugins
  hacen peticiones de red, y ninguna lleva datos tuyos:
  - `voz` descarga su instalador de
    [`nodox-studio/claude-voice`](https://github.com/nodox-studio/claude-voice) la primera
    vez que lo usas. El comando te avisa y lo apruebas tú.
  - `guard` consulta [OSV](https://osv.dev) para saber si un paquete que vas a instalar
    tiene un CVE conocido. Viaja el nombre y la versión del paquete, nada más. Se apaga
    con `CLAUKIT_OFFLINE=1`.

  Sin esos dos plugins, el kit no hace ninguna petición de red.
- **Nunca reescribe un backlog entero**, solo añade al final: puede haber otra sesión de
  Claude editando el mismo fichero a la vez.
- **Ningún comando borra ficheros.** `/backlog` sí borra *líneas* de tareas terminadas,
  que es su trabajo, y siempre a la vista.

## Requisitos

- **Todo el kit**: Claude Code. Los scripts son bash/zsh (macOS y Linux).
- **`guard`**: `python3` y `jq`. Sin dependencias más allá de la librería estándar.
- **`inbox` y `voz`**: macOS con [Ghostty](https://ghostty.org) — abren pestañas y paneles
  con AppleScript, y la primera vez macOS pedirá permiso de Accesibilidad para la terminal.
  El resto de plugins no dependen de ningún terminal concreto.

## Licencia

MIT — úsalo, cámbialo y redistribúyelo. Ver [LICENSE](LICENSE).

---

Hecho por [Nodox Studio](https://nodox.studio).
