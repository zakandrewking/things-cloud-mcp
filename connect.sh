#!/bin/bash
# Run from an interactive terminal. Never pass a password as a command argument.
set -euo pipefail
cd "$(dirname "$0")"
export WRANGLER_HIDE_BANNER=true
[[ -t 0 ]] || { echo "Run interactively in Terminal."; exit 1; }
cli=./node_modules/.bin/wrangler
"$cli" whoami
printf 'Check the account above. This will store your Things login in personal-things-mcp.\n'
"$cli" secret put THINGS_EMAIL
"$cli" secret put THINGS_PASSWORD
