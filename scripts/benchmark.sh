#!/usr/bin/env bash
set -euo pipefail

WRK_REPO="https://github.com/wg/wrk.git"
WRK_COMMIT="a211dd5a7050b1f9e8a9870b955110608f633b16"

if [ ! -d "wrk" ]; then
    if ! command -v git >/dev/null 2>&1; then
        sudo apt-get update
        sudo apt-get install -y -- git
    fi
    git clone --no-checkout -- "$WRK_REPO" wrk
    git -C wrk checkout --detach "$WRK_COMMIT"
    actual_commit="$(git -C wrk rev-parse HEAD)"
    if [ "$actual_commit" != "$WRK_COMMIT" ]; then
        echo "Unexpected wrk commit: $actual_commit" >&2
        exit 1
    fi
    make -C wrk -j "$(nproc)" > /dev/null 2>&1
fi

./wrk/wrk "$@"
