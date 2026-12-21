#!/usr/bin/env bash
set -euo pipefail
grep -n "owner" "$1"
