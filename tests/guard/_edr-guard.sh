#!/usr/bin/env bash
# Opt-in gate for the guard test suite. Sourced by every *.test.sh and run-all.sh.
#
# Why this exists
# ---------------
# These tests never execute an attack. They hand malicious *strings* to the hook
# as JSON and assert that the hook denies them. But to do that, the string has to
# travel on the command line of a child process (`jq -nc --arg c '<payload>'`),
# where an EDR agent reads it. The suite therefore prints textbook signatures in
# plain sight: reverse shells (`bash -i >& /dev/tcp/...`), `curl | bash`,
# `base64 -d | bash`, API keys piped to an external host, reads of `id_rsa`.
#
# From the outside this is indistinguishable from a real intrusion. On 2026-08-17
# a local run got the developer's laptop isolated from the corporate network by
# the security team. That is the expected outcome on any managed machine.
#
# Run this suite in CI (see .github/workflows/guard-tests.yml), not on a laptop
# with an endpoint agent. If you know what you are doing:
#
#     CLAUKIT_ALLOW_GUARD_TESTS=1 bash tests/run-all.sh

if [ "${CLAUKIT_ALLOW_GUARD_TESTS:-}" != "1" ]; then
  cat >&2 <<'EOF'

  ⚠  Guard test suite blocked.

  These tests feed textbook attack signatures (reverse shell, curl|bash,
  base64|bash, credential exfiltration, private-key reads) to the hook as
  strings. They execute nothing — but an EDR agent inspecting process command
  lines cannot tell the difference, and will flag the machine.

  This has already caused one host isolation. Run them in CI instead:
  .github/workflows/guard-tests.yml

  To override on a machine with no endpoint agent:
      CLAUKIT_ALLOW_GUARD_TESTS=1 bash tests/run-all.sh

EOF
  exit 2
fi
