#!/bin/bash
# block_sensitive_write.sh
# PreToolUse hook for Claude Code: stops Write and Edit from touching credential files.
#
# Why writing matters: once Claude has written a file, Claude Code tracks it. If you later paste
# a real key into that file and save, the change can be reported back into the conversation.
# Create credential files yourself, outside Claude Code. Example files such as .env.example are fine.
#
# Known gap: shell redirects such as echo > .env aren't covered.
#
# Install: cp this file to ~/.claude/hooks/ && chmod +x ~/.claude/hooks/block_sensitive_write.sh
# Wire up: see settings.example.json

INPUT=$(cat)
# Line 1 is the path as given. Line 2 is where it really points (symlinks resolved).
PATHS=$(printf '%s' "$INPUT" | python3 -c "
import json, os, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    sys.exit()
path = (data.get('tool_input') or {}).get('file_path') or ''
if path:
    print(path)
    print(os.path.realpath(os.path.join(data.get('cwd') or '', os.path.expanduser(path))))
" 2>/dev/null)
FILE_PATH=$(printf '%s\n' "$PATHS" | sed -n 1p)
REAL_PATH=$(printf '%s\n' "$PATHS" | sed -n 2p)
[[ -z "$FILE_PATH" ]] && exit 0

BASENAME=$(basename "$FILE_PATH")
LOWER=$(printf '%s' "$BASENAME" | tr '[:upper:]' '[:lower:]')

case "$LOWER" in
  .env.example|.env.sample|.env.template) exit 0 ;;
esac

FORBIDDEN_DIRS=()
READ_HOOK="$(dirname "$0")/block_sensitive_read.sh"
if [ -f "$READ_HOOK" ]; then
  eval "$(sed -n '/^FORBIDDEN_DIRS=(/,/^)/p' "$READ_HOOK")"
fi

# A folder name matches in any case, in the path as given or in its real location.
FILE_LOWER=$(printf '%s' "$FILE_PATH" | tr '[:upper:]' '[:lower:]')
REAL_LOWER=$(printf '%s' "$REAL_PATH" | tr '[:upper:]' '[:lower:]')
BLOCKED=""
for dir in "${FORBIDDEN_DIRS[@]}"; do
  DIR_LOWER=$(printf '%s' "$dir" | tr '[:upper:]' '[:lower:]')
  [[ "$FILE_LOWER" == *"$DIR_LOWER"* || "$REAL_LOWER" == *"$DIR_LOWER"* ]] && BLOCKED=1
done
if [[ "$LOWER" == ".env" ]] || [[ "$LOWER" == .env.* ]] || [[ "$LOWER" == .clasprc* ]] \
  || [[ "$LOWER" == "credentials.json" ]] || [[ "$LOWER" == "service-account.json" ]]; then
  BLOCKED=1
fi

if [[ -n "$BLOCKED" ]]; then
  echo "🚫 [block-write] $BASENAME holds credentials, so Claude must not create or edit it." >&2
  echo "🚫 [block-write] Ask the user to create it themselves, and have your program read it from there." >&2
  exit 2
fi

exit 0
