#!/usr/bin/env bash
# Prepare the feed validator (cmd/feedcheck) release files from a clean export
# of one reviewed commit. Does not publish or use credentials.
set -euo pipefail
if [[ $# != 2 || ! "$1" =~ ^[0-9a-f]{40}$ ]]; then
  echo 'Usage: prepare-feedcheck-release.sh FULL_MERGED_SOURCE_SHA EMPTY_OUTPUT_DIRECTORY' >&2
  exit 2
fi
source_sha="$1"
repo_root="$(git rev-parse --show-toplevel)"
git -C "$repo_root" cat-file -e "${source_sha}^{commit}"
# A release must come from reviewed code. FEEDCHECK_ALLOW_UNMERGED=1 skips this
# check to rehearse the build locally; never publish files made that way.
if [[ "${FEEDCHECK_ALLOW_UNMERGED:-}" != 1 ]]; then
  git -C "$repo_root" merge-base --is-ancestor "$source_sha" refs/remotes/origin/main
fi
output_dir="$(python3 - "$2" <<'PY'
from pathlib import Path
import sys
out=Path(sys.argv[1]).resolve()
if out.exists() and (not out.is_dir() or any(out.iterdir())):
    raise SystemExit('output directory must be absent or empty')
out.mkdir(parents=True, exist_ok=True)
print(out)
PY
)"
source_dir="$(mktemp -d "${TMPDIR:-/tmp}/feedcheck-source.XXXXXX")"
cleanup() { python3 - "$source_dir" <<'PY'
from pathlib import Path
import shutil,sys
path=Path(sys.argv[1])
if path.is_dir(): shutil.rmtree(path)
PY
}
trap cleanup EXIT
# The build uses only the exported commit, never the working tree.
git -C "$repo_root" archive "$source_sha" | tar -x -C "$source_dir"
toolchain="$(sed -n 's/^go \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/go\1/p' "$source_dir/go.mod")"
if [[ ! "$toolchain" =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'source must pin a stable Go toolchain in go.mod' >&2
  exit 1
fi
export GOWORK=off GOTOOLCHAIN="$toolchain" GOFLAGS='' GOOS=linux GOARCH=amd64 CGO_ENABLED=0
cd "$source_dir"
go mod edit -json | python3 -c 'import json,sys
m=json.load(sys.stdin)
if m.get("Module",{}).get("Path") != "github.com/craftedsignal/threat-bot":
    raise SystemExit("unexpected source module")
if m.get("Replace"):
    raise SystemExit("validator release must not use module replacements")'
# Every non-standard-library package linked into the validator, and the
# directory of each one that belongs to this module.
go list -mod=readonly -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./cmd/feedcheck > "$output_dir/dependencies.txt"
go list -mod=readonly -deps -f '{{if and (not .Standard) .Module .Module.Main}}{{.Dir}}{{end}}' ./cmd/feedcheck > "$source_dir/.local-package-dirs"
go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$output_dir/feedcheck-linux-amd64" ./cmd/feedcheck
go version -m "$output_dir/feedcheck-linux-amd64" > "$output_dir/build-info.txt"
python3 - "$source_sha" "$source_dir" "$output_dir" <<'PY'
import hashlib,json,sys
from pathlib import Path
source,tree,out=sys.argv[1],Path(sys.argv[2]).resolve(),Path(sys.argv[3])
binary=out/'feedcheck-linux-amd64'
info=(out/'build-info.txt').read_text()
deps=[]
for line in info.splitlines():
    fields=line.strip().split()
    if fields and fields[0]=='dep':
        deps.append(dict(zip(['module','version','checksum'],fields[1:4])))
# go.mod, go.sum and every file below the directory of each package of this
# module that the validator links, test files and fixtures included.
paths={tree/'go.mod',tree/'go.sum'}
for line in (tree/'.local-package-dirs').read_text().splitlines():
    package_dir=Path(line).resolve()
    if tree not in package_dir.parents:
        raise SystemExit('package outside the exported tree: '+line)
    paths.update(p for p in package_dir.rglob('*') if p.is_file())
files={str(p.relative_to(tree)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}
manifest={'schema_version':1,'source_repository':'CraftedSignal/threat-bot','source_sha':source,
          'platform':'linux/amd64','url':'https://github.com/CraftedSignal/threat-feed/releases/download/feedcheck-'+source+'/feedcheck-linux-amd64',
          'sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'size_bytes':binary.stat().st_size,
          'go_version':info.splitlines()[0].split(': ',1)[1],'dependencies':deps,'source_files':files,
          'build':{'cgo_enabled':False,'trimpath':True,'buildvcs':False,'linker_flags':'-s -w'}}
(out/'feedcheck-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(out/'feedcheck-manifest.json')
print('Release tag: feedcheck-'+source)
print('SHA256: '+manifest['sha256'])
PY
