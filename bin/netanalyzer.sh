#!/bin/bash
# bin/netanalyzer.sh (Unix için)

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_PATH="$(dirname "$SCRIPT_DIR")/lib"

# Ruby bul
if command -v rbenv &> /dev/null; then
    eval "$(rbenv init -)"
elif command -v rvm &> /dev/null; then
    [[ -s "$HOME/.rvm/scripts/rvm" ]] && source "$HOME/.rvm/scripts/rvm"
fi

RUBY_CMD=$(command -v ruby)

if [ -z "$RUBY_CMD" ]; then
    echo "Ruby not found. Please install Ruby 3.0+"
    exit 1
fi

# Root kontrolü
if [ "$EUID" -ne 0 ] && [[ "$*" == *"--stealth"* ]]; then
    echo "Root privileges required for stealth scan"
    echo "Run with: sudo $0 $*"
    exit 1
fi

# Çalıştır
exec "$RUBY_CMD" -I "$LIB_PATH" "$SCRIPT_DIR/netanalyzer" "$@"