#!/bin/sh
# The client against scylladb/scylla in Docker; the output must match
# expected.txt. Needs docker.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
slangc=${SLANGC:-slangc}
image=${SCYLLA_IMAGE:-scylladb/scylla:6.2}
run_dir=$(mktemp -d "${TMPDIR:-/tmp}/cassandra-live.XXXXXX")
name=slang-cassandra-live
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$run_dir"; }
trap cleanup EXIT HUP INT TERM

(cd "$run_dir" && "$slangc" "$repo/tests/live/main.sl" -o "$run_dir/live" > "$run_dir/build.log" 2>&1) ||
    { cat "$run_dir/build.log"; exit 1; }
docker run -d --name "$name" -p 19042:9042 "$image" --smp 1 --memory 512M --overprovisioned 1 >/dev/null
for _ in $(seq 1 90); do
    docker exec "$name" cqlsh -e "SELECT release_version FROM system.local" >/dev/null 2>&1 && break
    sleep 1
done
CASSANDRA_URL="cassandra://127.0.0.1:19042" \
    "$run_dir/live" > "$run_dir/out.txt" 2>&1 || { cat "$run_dir/out.txt"; exit 1; }
if diff -u "$repo/tests/live/expected.txt" "$run_dir/out.txt"; then
    echo "PASS cassandra live (scylla)"
else
    exit 1
fi
