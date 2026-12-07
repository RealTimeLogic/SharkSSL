#!/bin/sh
# Print the GCC or Clang driver flag for the target's ELF load segments.
# Pass the same compiler (and any target options) used for the application.
set -eu
target=$("$@" -dumpmachine)
case "$target" in
    aarch64*-*linux*|arm64*-*linux*) printf '%s\n' '-Wl,-z,max-page-size=65536' ;;
esac
