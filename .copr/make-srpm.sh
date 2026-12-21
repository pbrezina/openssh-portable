#!/bin/bash

set -euo pipefail

if [[ $# -ne 1 || -z $1 ]]; then
	echo "Usage: $0 OUTPUT_DIRECTORY" >&2
	exit 2
fi

outdir=$(realpath -m -- "$1")
mkdir -p -- "$outdir"
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

config=.distro/source-git.yaml
upstream_url=$(python3 -c \
	'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["upstream_project_url"])' \
	"$config")
upstream_ref=$(python3 -c \
	'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["upstream_ref"])' \
	"$config")

if ! git rev-parse --verify "${upstream_ref}^{commit}" >/dev/null 2>&1; then
	git fetch --no-tags "$upstream_url" \
		"refs/tags/$upstream_ref:refs/tags/$upstream_ref"
fi
git merge-base --is-ancestor "$upstream_ref" HEAD

packit --config "$config" srpm \
	--upstream-ref "$upstream_ref" \
	--output "$outdir/openssh.src.rpm"
