#!/usr/bin/env bash
# Fail-closed guard verifying that a Linux fwdi binary has zero dynamic library dependencies.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <path-to-linux-binary>" >&2
  exit 2
fi

BIN="$1"
if [[ ! -f "$BIN" ]]; then
  echo "ERROR: Binary not found: $BIN" >&2
  exit 1
fi

if ! command -v readelf >/dev/null 2>&1; then
  echo "ERROR: readelf (binutils) is required to verify static linking" >&2
  exit 1
fi

# 1. Must be an ELF binary
if ! readelf -h "$BIN" >/dev/null 2>&1; then
  echo "ERROR: $BIN is not a valid ELF binary" >&2
  exit 1
fi

# 2. Must NOT request a dynamic linker / program interpreter (PT_INTERP)
INTERP=$(readelf -l "$BIN" | grep -E '^\s*INTERP\b' || true)
if [[ -n "$INTERP" ]]; then
  echo "ERROR: $BIN requires a dynamic linker (PT_INTERP found):" >&2
  echo "$INTERP" >&2
  exit 1
fi

# 3. Must NOT reference ANY shared libraries (DT_NEEDED)
NEEDED=$(readelf -d "$BIN" 2>/dev/null | grep -E '\(NEEDED\)' || true)
if [[ -n "$NEEDED" ]]; then
  echo "ERROR: $BIN has dynamic shared-library dependencies (DT_NEEDED found):" >&2
  echo "$NEEDED" >&2
  exit 1
fi

# 4. Must NOT reference GLIBC symbol versions anywhere in dynamic symbol tables
GLIBC_VER=$(readelf --version-info "$BIN" 2>/dev/null | grep -i 'GLIBC_' || true)
if [[ -n "$GLIBC_VER" ]]; then
  echo "ERROR: $BIN references GLIBC symbol versions:" >&2
  echo "$GLIBC_VER" >&2
  exit 1
fi

echo "OK: $BIN is a fully static Linux ELF binary (no PT_INTERP, no DT_NEEDED, no GLIBC)."
