#!/bin/bash
# Run from an interactive terminal. Never pass a password as a command argument.
set -euo pipefail
cd "$(dirname "$0")"
export WRANGLER_HIDE_BANNER=true
[[ -t 0 ]] || { echo "Run interactively in Terminal."; exit 1; }
cli=./node_modules/.bin/wrangler
"$cli" whoami
printf 'Check the account above. This will store your Things login in personal-things-mcp.\n'
IFS= read -rs -p '1/2 Things Cloud email (hidden): ' email
printf '\n'
if [[ ! "$email" =~ ^[^[:space:]@/?#]+@[^[:space:]@/?#]+\.[^[:space:]@/?#]+$ ]]; then
  echo 'Invalid email. Nothing uploaded.' >&2
  exit 1
fi
IFS= read -rs -p '2/2 Things Cloud password (hidden): ' password
printf '\n'
if [[ -z "$password" || "$password" == "$email" ]]; then
  echo 'Password is empty or identical to email. Nothing uploaded.' >&2
  exit 1
fi
# Keep credentials out of argv, environment variables and files.
printf '%s\0%s' "$email" "$password" | node -e '
  const [THINGS_EMAIL, THINGS_PASSWORD] = require("node:fs").readFileSync(0, "utf8").split("\0");
  process.stdout.write(JSON.stringify({THINGS_EMAIL, THINGS_PASSWORD}));
' | "$cli" secret bulk
