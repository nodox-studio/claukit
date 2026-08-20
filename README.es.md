# ClauKit

*[Read in English](README.md)*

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
/plugin install start@claukit          # empieza por aquí
/plugin install backlog@claukit
/plugin install sessions@claukit
/plugin install inbox@claukit
/plugin install figma-accounts@claukit
/plugin install voice@claukit
```

Cada plugin es independiente: no hace falta instalarlos todos ni en un orden concreto.

Desde la terminal, sin abrir el menú de selección:

```
claude plugin install start@claukit --scope user
```

## Qué hay dentro

| Plugin | Tipo | Categoría | Entradas | Para qué sirve |
|---|---|---|---|---|
| **start** | comando + hook | productivity | `/kit` `/shortcuts` | La guía: qué hace cada pieza y configuración inicial guiada. Se presenta solo la primera vez que arrancas una sesión. |
| **backlog** | comando | productivity | `/task` `/backlog` | `/task` apunta una tarea sin cortarte lo que estás haciendo. `/backlog` la revisa contigo, la coloca en su sitio y borra lo que ya está hecho. |
| **sessions** | comando | productivity | `/save` `/continue` | `/save` escribe el estado de la sesión y deja un prompt de arranque. `/continue` lo recupera días después, te pregunta las decisiones que quedaron abiertas y sigue. |
| **inbox** | comando | productivity | `/inbox` | Una ventana aparte donde dictas tareas de *cualquier* proyecto con el nombre delante. Cada una cae en el backlog que le toca. |
| **figma-accounts** | comando | design | `/account` | Con varias cuentas de Figma conectadas, dice cuál está activa y fija la correcta. Casi todos los "no edit access" son eso. |
| **voice** | comando | productivity | `/dictate` | Dictado por voz con Whisper en local, en un panel de la terminal. |
| **windows** | comando | productivity | `/windows` | Reparte todas las ventanas de Ghostty en cuadrícula en un monitor. |

### Nombres cortos

Claude Code **siempre** antepone el nombre del plugin a sus comandos: `/sessions:save`, no
`/save`. No hay forma de desactivarlo, y teclear ese prefijo diez veces al día cansa.

Con **`/shortcuts`** se crean atajos sin prefijo en `~/.claude/commands/`: ficheros de dos
líneas que delegan en la skill del plugin. No duplican lógica, los dos nombres siguen
valiendo y aparecen sin reiniciar. Antes de escribir nada comprueba cada nombre contra tus
comandos, los otros plugins instalados y los nativos de Claude Code — un atajo que pise
`/voice` o `/resume` te deja sin el nativo.

Los tipos usan el vocabulario habitual: un **comando** lo invocas tú (`/algo`), un **hook**
se dispara solo ante un evento del host, una **skill** es una capacidad que el modelo decide
usar por su cuenta, y un **agente** es un subagente con su propio prompt de sistema.

## No asume cómo trabajas

Ningún comando da por hecha una estructura de carpetas. La raíz del proyecto se detecta
subiendo desde donde estés hasta encontrar un marcador (`brain/`, `.git/`, `.claude/`), y
si no encuentra nada **pregunta** en vez de inventarse una ruta.

Tres variables de entorno, si tu organización es distinta:

| Variable | Por defecto | Qué hace |
|---|---|---|
| `CLAUKIT_BRAIN_DIR` | `brain` | Nombre de la carpeta del brain dentro del proyecto (`docs`, `.brain`…). |
| `CLAUKIT_MARKERS` | `brain .git .claude` | Qué marca una raíz de proyecto. |
| `CLAUKIT_INDEX` | `~/.claude/proyectos.yml` | Dónde vive el índice de proyectos que usa `/inbox`. |

## Qué hace en tu máquina

Conviene saberlo antes de instalar nada:

- **Escribe dentro de tus proyectos**: `brain/backlog.md` y, con el plugin de sesiones, los
  ficheros del brain. Nada más.
- **Escribe en `~/.claude/`**: el registro de sesiones, la marca de bienvenida
  (`.claukit-bienvenida`) y, si lo aceptas, el índice de proyectos (`proyectos.yml`).
- **No hay telemetría.** Nada de lo que haces se registra ni se envía. Solo dos plugins
  hacen peticiones de red, y ninguna lleva datos tuyos:
  - `voice` descarga su instalador de
    [`nodox-studio/claude-voice`](https://github.com/nodox-studio/claude-voice) la primera
    vez que lo usas. El comando te avisa y lo apruebas tú.
    con `CLAUKIT_OFFLINE=1`.

  Sin esos dos plugins, el kit no hace ninguna petición de red.
- **Nunca reescribe un backlog entero**, solo añade al final: puede haber otra sesión de
  Claude editando el mismo fichero a la vez.
- **Ningún comando borra ficheros.** `/backlog` sí borra *líneas* de tareas terminadas,
  que es su trabajo, y siempre a la vista.

## Requisitos

- **Todo el kit**: Claude Code. Los scripts son bash/zsh (macOS y Linux).
- **`inbox` y `voice`**: macOS con [Ghostty](https://ghostty.org) — abren pestañas y paneles
  con AppleScript, y la primera vez macOS pedirá permiso de Accesibilidad para la terminal.
  El resto de plugins no dependen de ningún terminal concreto.

## Contribuir

Cada pieza declara su categoría y su tipo, trae documentación para el **usuario** y para el
**LLM que la instala**, y sigue [Conventional Commits](https://www.conventionalcommits.org).
Ver [CONTRIBUTING.md](CONTRIBUTING.md).

## Licencia

MIT — úsalo, cámbialo y redistribúyelo. Ver [LICENSE](LICENSE).

---

Hecho por [Nodox Studio](https://nodox.studio).

## El guard ya no vive aquí

El hook de seguridad que antes venía en este repo está en
[nodox-studio/claukit-guard](https://github.com/nodox-studio/claukit-guard).

Bloquea comandos destructivos, lecturas de secretos y paquetes maliciosos, lo que implica que
lleva listas de nombres de variables con credenciales, patrones de reverse shell y dominios
maliciosos, y se ejecuta en cada llamada de herramienta. Eso es lo que exige su trabajo, y es
también indistinguible de un robador de credenciales para un antivirus. En un equipo con EDR
saltará la alarma, y **eso es el agente haciendo su trabajo, no un fallo que sortear**. Se separó
para que este repo se pueda clonar en un equipo gestionado sin arrastrar firmas de ataque.
Lee su README antes de instalarlo en un equipo corporativo.
