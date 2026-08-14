---
description: Abre el dictado por voz (Whisper en local) en un panel de la terminal
allowed-tools: Bash(osascript:*), Bash(open:*)
---

Abre la herramienta de dictado por voz claude-voice (Nodox) en un split de Ghostty. Si falta algo por instalar, se configura solo. No confundir con el voice mode nativo de Claude Code (/voice).

**Requiere macOS + Ghostty.** En otro sistema, dilo en una línea y no ejecutes nada.

⚠️ **La primera vez, el paso 1 descarga y ejecuta un script de instalación** desde
`github.com/nodox-studio/claude-voice`. Antes de lanzarlo, dile al usuario en una línea
que va a hacer eso y **deja que apruebe él la ejecución** — no lo cueles como paso
rutinario. Si ya está instalado, el script no descarga nada y termina en menos de un
segundo.

Sigue estos pasos exactamente, sin explicar nada entre medias:

1. Ejecuta este bash (setup idempotente: si ya está todo instalado tarda menos de 1 segundo; si no, instala lo necesario sin preguntar):

```bash
sh -c 'REPO="$(cat "$HOME/.config/voice-prompt/repo" 2>/dev/null)"; if [ -f "$REPO/setup.sh" ]; then zsh "$REPO/setup.sh"; else curl -LsSf https://raw.githubusercontent.com/nodox-studio/claude-voice/main/setup.sh | zsh; fi'
```

2. Si el paso 1 terminó bien, abre el split con la herramienta:

```bash
osascript -e 'tell application "Ghostty" to activate' && sleep 0.3 && osascript -e 'tell application "System Events" to tell process "Ghostty" to keystroke "d" using {command down}' && sleep 0.6 && osascript -e 'tell application "System Events" to tell process "Ghostty" to keystroke "voice\n"'
```

3. Si el osascript del paso 2 falla con un error de accesibilidad ("not allowed assistive access" o error 1002), ejecuta `open "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"` y dile al usuario en una línea: "Activa Ghostty en Accesibilidad (panel abierto) y vuelve a lanzar /voz." No hagas nada más.

4. Si todo fue bien, confirma con una sola línea: "🎙 Voice abierto en panel derecho — ya está grabando: habla y pulsa Enter." Si el paso 1 instaló algo por primera vez, añade: "La primera grabación pedirá permiso de micrófono (diálogo de macOS)."
