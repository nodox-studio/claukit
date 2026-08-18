#!/usr/bin/env bash
# Runs when a session starts. The FIRST time (and only the first) it injects context
# so Claude introduces the kit to the user. After that it does nothing: a greeting
# repeated every session would be noise, not onboarding.
#
# To see it again:  rm ~/.claude/.claukit-bienvenida

MARK="${CLAUKIT_MARCA:-$HOME/.claude/.claukit-bienvenida}"
OLD_MARK="$HOME/.claude/.claude-kit-bienvenida"   # name used before 0.2.0

[ -f "$MARK" ] && exit 0

# Anyone coming from the old name has already been greeted: migrate their marker
# instead of welcoming them again, which is not what a rename should cost them.
if [ -f "$OLD_MARK" ]; then
  mv "$OLD_MARK" "$MARK" 2>/dev/null || cp "$OLD_MARK" "$MARK" 2>/dev/null
  exit 0
fi

mkdir -p "$(dirname "$MARK")" 2>/dev/null
date '+%Y-%m-%d %H:%M' > "$MARK" 2>/dev/null

cat << 'INNER'
[ClauKit freshly installed — first session]

Before anything else, introduce yourself briefly to the user: they have just installed
ClauKit and have no idea what they got. In 4-6 lines, in their language:

- Say which commands they have available RIGHT NOW (look at the ones that actually exist
  in this session; they may have installed only some pieces of the kit) and what each is
  for, one line each, in plain words.
- Recommend where to start: `/task` to note something without stopping, and `/save` at the
  end of the day if they have the sessions plugin.
- Tell them `/kit` has the full guide and the initial setup.
- Mention in one line that commands carry their plugin's name in front (`/sessions:save`)
  because Claude Code imposes it, and that `/shortcuts` creates short prefix-free names.
  It's the first thing that grates when using it.

Don't make it long, don't turn it into a tutorial, and don't ask them to configure anything
now. Then carry on normally with whatever they came to do.
INNER

exit 0
