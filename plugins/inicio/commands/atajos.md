---
description: Crea atajos cortos para los comandos del kit, sin el prefijo del plugin
argument-hint: [nombre del comando]  (vacío = todos)
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/atajos.sh":*), Read, Write
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/atajos.sh"`

Comando concreto pedido: **$ARGUMENTS**

Claude Code **namespacia siempre** los comandos de plugin como `plugin:comando`, y no hay
forma de desactivarlo. Escribir `/sesiones:retomar` cada vez es lento y, cuando dos comandos
del mismo plugin empiezan igual, el usuario se equivoca al elegir en la lista.

Un comando personal en `~/.claude/commands/` **no** lleva prefijo. Este comando crea esos
atajos: ficheros de dos líneas que **delegan** en la skill del plugin. No duplican lógica,
así que cuando el plugin se actualiza, el atajo sigue valiendo.

Haz esto:

1. **Lee el informe de arriba.** Tienes los atajos que ya existen, marcados como propios del
   kit (regenerables) o **AJENOS** (de otra fuente), y las skills que aportan los plugins
   instalados con el nombre que tendría cada atajo.

2. **Comprueba los nativos.** El script no puede listarlos desde disco, así que **cotéjalo
   con los comandos que ves disponibles en tu propia sesión**. Un atajo que pise un nativo
   se lo quita al usuario: `/voice`, `/resume`, `/review`, `/init`, `/config` y compañía
   están cogidos. Si el nombre natural choca, propón una alternativa — no lo crees igualmente.

3. **Pregunta antes de escribir**, con un formulario (AskUserQuestion): qué atajos quiere y
   con qué nombre. Recomienda nombres **cortos y que no se parezcan entre sí**: si dos
   comandos del mismo plugin empiezan por la misma letra, el usuario acabará confundiéndolos
   al elegir con el teclado. Si pasó un comando concreto en `$ARGUMENTS`, ve solo a por ese.

4. **Escribe cada atajo** en el directorio que indica el informe, con esta forma exacta:

   ```markdown
   ---
   description: <VERBO en mayúsculas> — <qué hace, en una línea>
   argument-hint: <igual que el comando original, si tiene>
   ---

   Invoca la skill `<plugin>:<comando>` pasándole estos argumentos: $ARGUMENTS

   Atajo local sin prefijo del plugin `<plugin>` de ClauKit. No repliques aquí su lógica:
   llama a la skill y sigue sus instrucciones al pie de la letra.
   ```

   Empieza la descripción con un **verbo en mayúsculas distinto** para cada uno (GUARDAR,
   ABRIR, APUNTAR, REVISAR…): es lo que el usuario lee de un vistazo en la lista, y es lo
   que evita que confunda dos comandos hermanos.

5. **Nunca sobrescribas un atajo marcado como AJENO** sin decírselo al usuario y esperar su
   respuesta. Puede ser un comando suyo que lleva años usando.

6. Al terminar, dile qué nombres tiene ahora y que aparecen **sin reiniciar**. El comando
   con prefijo sigue funcionando: el atajo no lo sustituye, convive con él.
