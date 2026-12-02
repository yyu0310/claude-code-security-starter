#!/bin/bash
# bash_security_gate.sh
# PreToolUse hook for Claude Code: covers what block_sensitive_read.sh can't see in the Bash tool.
#   1. Reading a sensitive file through the shell (cat, head, grep, python...) is denied.
#   2. rm -rf, git reset --hard and force push ask you first.
#
# This is pattern matching, not a sandbox. A script built to get around it still can.
# Known gaps: recursive search from a parent folder, wildcards such as cat cred*.json, split
# names such as cred''entials.json, and paths assembled from variables.
#
# Install: cp this file to ~/.claude/hooks/ && chmod +x ~/.claude/hooks/bash_security_gate.sh
# Wire up: see settings.example.json

INPUT=$(cat)
COMMAND=$(printf '%s' "$INPUT" | python3 -c "
import json, sys
try:
    print((json.load(sys.stdin).get('tool_input') or {}).get('command') or '')
except ValueError:
    pass
" 2>/dev/null)
[ -z "$COMMAND" ] && exit 0

# ask only records a reason. Every check still runs, and a deny anywhere beats an ask.
# Without that, "cat .env && rm -rf x" would stop at the rm prompt, and approving it would read .env.
ASK_REASON=""
ask() {
  ASK_REASON="${ASK_REASON:+$ASK_REASON }$1"
}

deny() {
  echo "🚫 [bash-gate] This command touches a sensitive file with a program that can read it." >&2
  echo "🚫 [bash-gate] Contents will NOT be sent to Anthropic servers. To check a file exists, use ls or stat." >&2
  exit 2
}

# ── Destructive commands ──────────────────────────────────────────────────────
if printf '%s' "$COMMAND" | grep -qE '(^|[;&|([:space:]\\])([^[:space:]]*/)?rm[[:space:]]' \
  && printf '%s' "$COMMAND" | grep -qE '[[:space:]](-[A-Za-z]*[rR][A-Za-z]*|--recursive)([[:space:]]|$)' \
  && printf '%s' "$COMMAND" | grep -qE '[[:space:]](-[A-Za-z]*f[A-Za-z]*|--force)([[:space:]]|$)'; then
  ask "This runs rm -rf. Check that the target is correct."
fi
if printf '%s' "$COMMAND" | grep -qE 'git[[:space:]]+([^;|&]*[[:space:]])?reset[[:space:]]+[^;|&]*--hard'; then
  ask "This runs git reset --hard, which discards uncommitted work for good."
fi
if printf '%s' "$COMMAND" | grep -qE 'git[[:space:]]+([^;|&]*[[:space:]])?push([[:space:]]+[^;|&]*)?[[:space:]](--force(-with-lease)?|-[A-Za-z]*f[A-Za-z]*|\+[^[:space:]]+)([[:space:]]|$)'; then
  ask "This is a force push, which rewrites history on the remote."
fi

# ── Sensitive files ───────────────────────────────────────────────────────────
PATTERN='\.env([^a-zA-Z0-9_-]|$)|\.clasprc|credentials\.json|service-account\.json'

# Reuse the folder list from block_sensitive_read.sh, so there's one place to edit.
FORBIDDEN_DIRS=()
READ_HOOK="$(dirname "$0")/block_sensitive_read.sh"
if [ -f "$READ_HOOK" ]; then
  eval "$(sed -n '/^FORBIDDEN_DIRS=(/,/^)/p' "$READ_HOOK")"
fi
for dir in "${FORBIDDEN_DIRS[@]}"; do
  PATTERN="$PATTERN|$dir"
done

# Example files hold no real values. macOS treats CREDENTIALS.JSON and credentials.json as one file.
if printf '%s' "$COMMAND" | sed -E 's/\.env\.(example|sample|template)//g' | grep -qiE "$PATTERN"; then
  # Split on shell separators and check every verb. These verbs can't print a file's contents.
  # cp, find and file stay off the list: cp x /dev/stdout, find -exec and file -f all can.
  while IFS= read -r segment; do
    segment="${segment#"${segment%%[![:space:]]*}"}"
    segment=$(printf '%s' "$segment" | sed -E 's/^([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]*)+//')
    [ -z "$segment" ] && continue
    verb=$(printf '%s' "$segment" | sed -E 's/^([[:alnum:]_.\/-]+).*/\1/')
    case "${verb##*/}" in
      ls|stat|du|test|\[|mv|rm|chmod|chown|touch|mkdir|rmdir|ln|echo|printf|basename|dirname|wc) ;;
      git)
        case "$(printf '%s' "$segment" | awk '{print $2}')" in
          add|commit|status|rm|mv|check-ignore|ls-files) ;;
          *) deny ;;
        esac
        ;;
      *) deny ;;
    esac
  done <<< "$(printf '%s' "$COMMAND" | tr ';|&()`' '\n')"
fi

if [ -n "$ASK_REASON" ]; then
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"%s"}}\n' "$ASK_REASON"
fi
exit 0
