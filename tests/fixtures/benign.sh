#!/usr/bin/env bash
set -euo pipefail
for file in *.txt; do
    printf '%s\n' "$file"
done
