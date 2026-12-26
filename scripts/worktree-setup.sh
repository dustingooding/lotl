#!/usr/bin/env bash
# Prepare a new Paseo worktree by reusing the main checkout's debug build output

set -euo pipefail

source_checkout="${PASEO_SOURCE_CHECKOUT_PATH:?must point to the main checkout}"

if [[ -d "$source_checkout/target/debug" && ! -e target/debug ]]; then
  echo "Cloning target/debug"
  mkdir -p target
  cp -a --reflink=auto "$source_checkout/target/debug" target/debug
fi

mise trust
mise install
