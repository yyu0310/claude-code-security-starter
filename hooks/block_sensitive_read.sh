#!/bin/bash
# block_sensitive_read.sh
# PreToolUse hook for Claude Code: blocks Read, Grep and Glob on sensitive files and paths.
# Exit 2 cancels the tool call, and Claude Code shows stderr to the model.
#
# Install: cp this file to ~/.claude/hooks/ && chmod +x ~/.claude/hooks/block_sensitive_read.sh
# Wire up: see settings.example.json

# ── User config ───────────────────────────────────────────────────────────────
# Directories: any path containing one of these strings is blocked.
# bash_security_gate.sh and block_sensitive_write.sh read this same list.
FORBIDDEN_DIRS=(
  # "secrets"
  # "no-ai-read"
)

# Exact basenames to block, for files the patterns below don't match.
FORBIDDEN_FILES=(
  # "my-passwords.md"
)
# ─────────────────────────────────────────────────────────────────────────────

INPUT=$(cat)

# Grep's search text isn't checked, or searching for the word "token" would be blocked.
CANDIDATES=$(printf '%s' "$INPUT" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    sys.exit()
tool_input = data.get('tool_input') or {}
tool = data.get('tool_name', '')
items = [tool_input.get('file_path'), tool_input.get('path')]
if tool == 'Glob':
    items.append(tool_input.get('pattern'))
if tool == 'Grep':
    items.append(tool_input.get('glob'))
print('\n'.join(item for item in items if item))
" 2>/dev/null)

[[ -z "$CANDIDATES" ]] && exit 0

REASON=""
while IFS= read -r CANDIDATE; do
  [[ -z "$CANDIDATE" ]] && continue
  BASENAME=$(basename "$CANDIDATE")
  # macOS treats CREDENTIALS.JSON and credentials.json as the same file.
  LOWER=$(printf '%s' "$BASENAME" | tr '[:upper:]' '[:lower:]')
  PATH_LOWER=$(printf '%s' "$CANDIDATE" | tr '[:upper:]' '[:lower:]')

  for dir in "${FORBIDDEN_DIRS[@]}"; do
    if [[ "$CANDIDATE" == *"$dir"* ]]; then
      REASON="Path is inside a forbidden directory ($dir)"
    fi
  done

  for file in "${FORBIDDEN_FILES[@]}"; do
    if [[ "$BASENAME" == "$file" ]]; then
      REASON="Blocked by the forbidden filename list: $BASENAME"
    fi
  done

  case "$LOWER" in
    .env.example|.env.sample|.env.template) continue ;;
  esac

  if [[ "$LOWER" == ".env" ]] || [[ "$LOWER" == .env.* ]]; then
    REASON=".env files must not be read. Ask the user to edit them directly"
  elif [[ "$LOWER" == .clasprc* ]]; then
    REASON=".clasprc* contains OAuth tokens"
  elif [[ "$LOWER" == "credentials.json" ]] || [[ "$LOWER" == "service-account.json" ]]; then
    REASON="$BASENAME is a known credential file"
  elif [[ "$LOWER" =~ ^id_(rsa|ed25519|ecdsa|dsa) ]] && [[ "$LOWER" != *.pub ]]; then
    # No keyword in these names, so the rule below misses them. Public keys (.pub) are fine to read.
    REASON="$BASENAME looks like an SSH private key"
  elif [[ "$LOWER" == "hosts.yml" ]] && [[ "$PATH_LOWER" == */gh/hosts.yml ]]; then
    REASON="The GitHub CLI's hosts.yml holds login tokens"
  elif [[ "$LOWER" =~ (secret|credential|token|key) ]]; then
    REASON="Filename contains a sensitive keyword ($BASENAME)"
  fi

  [[ -n "$REASON" ]] && break
done <<< "$CANDIDATES"

if [[ -n "$REASON" ]]; then
  echo "🚫 [block-read] $REASON" >&2
  echo "🚫 [block-read] File contents will NOT be sent to Anthropic servers" >&2
  exit 2
fi

exit 0
