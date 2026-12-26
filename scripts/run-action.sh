#!/usr/bin/env bash
# Inputs arrive as environment variables, so nothing in them is read as shell code.
set -euo pipefail

args=("--format" "$AUDIT_FORMAT")
if [ -n "$AUDIT_OUTPUT" ]; then args+=("--output" "$AUDIT_OUTPUT"); fi
if [ -n "$AUDIT_FAIL_ON" ]; then args+=("--fail-on" "$AUDIT_FAIL_ON"); fi
if [ "$AUDIT_ACCEPT_UNREAD" = "true" ]; then args+=("--accept-unread"); fi

node "$GITHUB_ACTION_PATH/dist/cli.js" "${args[@]}" -- "$AUDIT_TARGET"
