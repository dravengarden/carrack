#!/usr/bin/env bash

set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
state_root=${XDG_STATE_HOME:-"$HOME/.local/state"}/carrack/opentofu

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

require_stack() {
    local stack=$1
    [[ "$stack" =~ ^[a-z0-9-]+$ ]] || die "invalid stack name: $stack"
    local stacks=${CARRACK_OPENTOFU_STACKS:-"$repo_root/infra/opentofu/stacks"}
    [[ "$stacks" == /* ]] || die "stack root must be an absolute path"
    stack_dir="$stacks/$stack"
    [[ -d "$stack_dir" ]] || die "unknown stack: $stack"
}

require_run_id() {
    local run_id=$1
    [[ "$run_id" =~ ^[a-z0-9][a-z0-9-]{2,127}$ ]] || die "invalid run ID: $run_id"
}

sha256_file() {
    sha256sum "$1" | cut -d' ' -f1
}

init_stack() {
    local stack=$1
    mkdir -p "$state_root"
    chmod 700 "$state_root"
    tofu -chdir="$stack_dir" init -input=false \
        -backend-config="path=$state_root/$stack.tfstate"
}

init_run_stack() {
    local stack=$1
    local run_id=$2
    local layout="$repo_root/runs/$run_id/state-layout.json"
    if [[ ! -f $layout ]]; then
        # Runs created before per-worker state remain on the legacy backend so
        # their saved plan, destroy, and audit lifecycle stay reproducible.
        unset TF_DATA_DIR
        init_stack "$stack"
        return
    fi
    jq -e '.version == 1 and .layout == "per-worker-v1"' "$layout" >/dev/null \
        || die "unsupported state layout for run: $run_id"
    local backend="$state_root/runs/$stack/$run_id.tfstate"
    export TF_DATA_DIR="$state_root/tfdata/$stack/$run_id"
    mkdir -p "$(dirname "$backend")" "$TF_DATA_DIR"
    chmod 700 "$state_root" "$state_root/runs" "$state_root/runs/$stack" \
        "$state_root/tfdata" "$state_root/tfdata/$stack" "$TF_DATA_DIR"
    tofu -chdir="$stack_dir" init -reconfigure -input=false \
        -backend-config="path=$backend"
}
