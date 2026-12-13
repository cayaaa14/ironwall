#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

echo "[guardrails] Checking for disallowed #[ignore] attributes..."
if grep -rnE '#\[ignore(\s*=|\])' crates/; then
  echo "ERROR: Found #[ignore] in crates/. Remove ignored tests or justify per AGENTS.md." >&2
  exit 1
fi

echo "[guardrails] Checking for disallowed shell invocations in production code..."
if grep -rnE '(Command::new\s*\(\s*"(sh|bash|/bin/sh|/bin/bash)"|sh\s+-c)' crates/*/src/; then
  echo "ERROR: Disallowed shell invocation detected in crates/*/src/." >&2
  exit 1
fi

if command -v cargo >/dev/null 2>&1; then
  echo "[guardrails] Verifying zero OpenSSL dependencies in workspace..."
  if cargo tree --workspace 2>/dev/null | grep -iE '(^|[[:space:]])openssl(-sys)?[[:space:]]'; then
    echo "ERROR: OpenSSL dependency detected. Use rustls-tls / pure-Rust crypto only." >&2
    exit 1
  fi
fi

echo "[guardrails] All CI guardrail checks passed."
