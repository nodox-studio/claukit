---
description: Dice con qué cuenta de Figma estás trabajando y fija cuál usar durante el resto de la sesión
argument-hint: [nombre del contexto]  (vacío = solo diagnóstico)
allowed-tools: Bash(claude mcp list:*), Bash(cat:*), Read
---
!`claude mcp list 2>/dev/null | grep -iE "figma" || echo "sin servidores figma"`

Contexto pedido: **$ARGUMENTS**

Arriba están los servidores MCP de Figma conectados. Cuando hay **más de uno** (típico si
usas una cuenta personal y otra de empresa), cada uno arrastra su propia sesión OAuth, y
Claude puede acabar escribiendo con la cuenta equivocada sin avisar. Este comando existe
para que eso no pase.

⚠️ **Un "no edit access" casi siempre es la cuenta equivocada, no un permiso del archivo.**

INSTRUCCIONES:

1. **Si solo hay un servidor de Figma**: llama a su `whoami`, di en una línea con qué
   cuenta se está trabajando y termina. No hay nada que elegir.

2. **Si hay varios y el argumento está vacío**: llama a `whoami` en TODOS y muestra una
   tabla con servidor, prefijo de herramientas (`mcp__<servidor>__*`), handle, email y
   plan. No cambies nada. Termina preguntando cuál quiere fijar.

3. **Si hay varios y viene un argumento**: cásalo con el servidor que corresponda (por
   nombre del servidor, por el email o por el nombre que el usuario le dé a ese contexto)
   y **fija esa cuenta para el RESTO de la sesión**: a partir de ahí usa SIEMPRE el prefijo
   de herramientas de ese servidor para cualquier operación de Figma, lectura o escritura,
   y NUNCA el del otro. Verifica con `whoami` y confirma en una línea:
   "🎨 Figma activo: <contexto> — <email>".

4. **Si el servidor elegido da error de autenticación**, dile al usuario que ejecute
   `claude mcp login <servidor>` (o `/mcp` dentro de Claude Code) y que en el navegador
   use **"Log in with a different account"** o una ventana privada: si no, el navegador
   reutiliza la sesión de la otra cuenta y vuelve a conectar la equivocada.

5. Si el usuario tiene apuntado en algún sitio qué cuenta corresponde a cada proyecto
   (un CLAUDE.md, una memoria, el brain del proyecto), respétalo antes que adivinar.

REGLA PERMANENTE para el resto de la sesión: antes de la **primera escritura** en un
archivo de Figma, comprueba con `whoami` que la cuenta activa es la del contexto de este
proyecto.
