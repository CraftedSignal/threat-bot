#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?}"
: "${BASELINE_MIB:?}"
: "${SCENARIO_CONCURRENCY:?}"
case "$BASELINE_MIB:$SCENARIO_CONCURRENCY" in 378:1|378:2|570:1|570:2) ;; *) exit 2 ;; esac
lab="$(mktemp -d "$RUNNER_TEMP/segment-memory.XXXXXX")"
name="segment-memory-${GITHUB_RUN_ID:-local}-${BASELINE_MIB}-${SCENARIO_CONCURRENCY}"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$lab"' EXIT
mkdir -p "$lab/context" "$lab/fixture"
chmod 777 "$lab/fixture"
CGO_ENABLED=0 go test -c -o "$lab/context/testbin" ./internal/publisher
printf 'FROM scratch\nCOPY testbin /testbin\nENTRYPOINT ["/testbin"]\n' > "$lab/context/Dockerfile"
docker build --network=none --tag local-segment-memory "$lab/context"
docker run --rm --network=none --env SEGMENT_GENERATE=/data/synthetic \
  --volume "$lab/fixture:/data:rw" local-segment-memory \
  -test.run '^TestLocalGenerateSynthetic$' -test.v
set +e
docker run --name "$name" --network=none --memory=1g --memory-swap=1g --cpus=0.5 \
  --env GOMEMLIMIT=384MiB --env GOMAXPROCS=2 \
  --env SEGMENT_SYNTHETIC_FILE=/data/synthetic \
  --env SEGMENT_BASELINE_MIB="$BASELINE_MIB" --env SEGMENT_CONCURRENCY="$SCENARIO_CONCURRENCY" \
  --volume "$lab/fixture:/data:ro" local-segment-memory \
  -test.run '^TestLocalSyntheticCgroup$' -test.v
status=$?
set -e
docker inspect --format 'exit={{.State.ExitCode}} oom_killed={{.State.OOMKilled}}' "$name"
exit "$status"
