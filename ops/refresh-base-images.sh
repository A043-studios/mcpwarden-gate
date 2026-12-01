#!/usr/bin/env bash
# Pulls the base image named in ops/base-images.env and writes its current index digest back.
# Needs a running Docker daemon. Review `git diff ops/base-images.env` before you commit.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
env_file="$here/base-images.env"
ref="$(grep -E '^PYTHON_REF=' "$env_file" | cut -d= -f2-)"
tag="${ref%%@*}"
docker pull --quiet "$tag" >/dev/null
digest="$(docker inspect "$tag" --format '{{index .RepoDigests 0}}')"      # python@sha256:...
digest="${digest#*@}"
[ -n "$digest" ] || { echo "no digest for $tag" >&2; exit 1; }
tmp="$(mktemp)"
sed -E "s|^PYTHON_REF=.*|PYTHON_REF=${tag}@${digest}|" "$env_file" > "$tmp"
mv "$tmp" "$env_file"
echo "PYTHON_REF=${tag}@${digest}"
