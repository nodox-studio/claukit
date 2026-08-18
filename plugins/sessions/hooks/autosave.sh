#!/usr/bin/env bash
# UserPromptSubmit hook — offers to save the session once context fills up.
#
# Why: a long session dies at compaction with its state only in the transcript.
# Saving at a threshold means the next window starts knowing what this one knew.
# It fires ONCE per session (flag file), because nagging is worse than not asking.
#
#   CLAUKIT_AUTOSAVE=0        turns it off
#   CLAUKIT_AUTOSAVE_PCT=70   threshold, in percent of the context window

set -u
[ "${CLAUKIT_AUTOSAVE:-1}" = "0" ] && exit 0

command -v jq >/dev/null 2>&1 || exit 0

input=$(cat)
transcript=$(printf '%s' "$input" | jq -r '.transcript_path // empty')
session=$(printf '%s' "$input" | jq -r '.session_id // empty')
model_id=$(printf '%s' "$input" | jq -r '.model.id // empty')

[ -n "$transcript" ] && [ -f "$transcript" ] || exit 0

# Context window by model: the 1M variants announce themselves in the id.
case "$model_id" in
  *"[1m]"*) limit=1000000 ;;
  *)        limit=200000  ;;
esac

# Newest-first read of the transcript. tail -r is BSD/macOS, tac is GNU: without
# one of them we would scan the whole file, so bail out instead.
if command -v tac >/dev/null 2>&1; then reverse="tac"
elif tail -r /dev/null >/dev/null 2>&1;  then reverse="tail -r"
else exit 0
fi

used=$($reverse "$transcript" 2>/dev/null | while IFS= read -r line; do
  u=$(printf '%s' "$line" | jq -r '
    if (.message.usage // empty) then
      ((.message.usage.input_tokens // 0)
       + (.message.usage.cache_read_input_tokens // 0)
       + (.message.usage.cache_creation_input_tokens // 0))
    else empty end' 2>/dev/null)
  if [ -n "$u" ] && [ "$u" != "0" ]; then echo "$u"; break; fi
done)

[ -n "$used" ] || exit 0
pct=$(( used * 100 / limit ))
threshold="${CLAUKIT_AUTOSAVE_PCT:-70}"

# One flag per session, kept out of any project: this is host state, not work.
FLAGS="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/.claukit/autosave"
FLAG="$FLAGS/$session"
mkdir -p "$FLAGS" 2>/dev/null

if [ "$pct" -ge "$threshold" ] && [ -n "$session" ] && [ ! -f "$FLAG" ]; then
  touch "$FLAG"
  cat <<EOF
[CLAUKIT CONTEXT AUTOSAVE — ${pct}%] This window has passed ${threshold}% of its context
window. BEFORE answering the user, invoke the \`sessions:save\` skill: it writes the state
into the project brain, updates the resume memory and leaves a startup prompt. When you
confirm, say the percentage ("💾 Saved at ${pct}%"). Then carry on with what the user
actually asked. Do not save again unless they ask.
EOF
fi
exit 0
