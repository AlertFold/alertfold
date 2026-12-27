#!/usr/bin/env bash
# Builds the Docker image and tests it. Needs Docker with buildx, curl and Trivy.
#
#   scripts/image.sh           build alertfold:dev for this computer
#   scripts/image.sh all       the same for amd64 and arm64
#   scripts/image.sh publish   and push both to the registry, as the version in
#                              Cargo.toml and as latest
#
# Alertfold is compiled for the other architecture without emulation. Only its test
# is emulated, which Docker Desktop does by itself and Linux does with QEMU.
set -euo pipefail
cd "$(dirname "$0")/.."

name=ghcr.io/alertfold/alertfold
source=https://github.com/AlertFold/alertfold
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
revision=$(git rev-parse HEAD)

die() { echo "error: $*" >&2; exit 1; }

command=${1:-build}
case "$command" in
    build) platforms=$(docker version --format '{{.Server.Arch}}') ;;
    all | publish) platforms='amd64 arm64' ;;
    *) die "unknown command: $command. Use build, all or publish" ;;
esac
command -v trivy >/dev/null || die "Trivy is not installed: https://trivy.dev"

if [ "$command" = publish ]; then
    [ -z "$(git status --porcelain)" ] || die "there are changes without a commit"
    # A published version never changes.
    if docker buildx imagetools inspect "$name:$version" >/dev/null 2>&1; then
        die "$name:$version is already published"
    fi
fi

build() {
    docker buildx build \
        --label "org.opencontainers.image.title=Alertfold" \
        --label "org.opencontainers.image.source=$source" \
        --label "org.opencontainers.image.url=https://alertfold.com" \
        --label "org.opencontainers.image.licenses=AGPL-3.0-only" \
        --label "org.opencontainers.image.version=$version" \
        --label "org.opencontainers.image.revision=$revision" \
        "$@" .
}

files=$(mktemp -d)
cat >"$files/alertfold.toml" <<'END'
listen = "0.0.0.0:8080"
database = "/data/alertfold.db"
[web]
no_password = true
[[sources]]
name = "test"
kind = "events"
token = { env = "TOKEN" }
[[destinations]]
name = "nowhere"
[destinations.webhook]
url = "http://127.0.0.1:9"
END
# The image runs as another user.
chmod 755 "$files" && chmod 644 "$files/alertfold.toml"

container=
volume=
clean() {
    [ -z "$container" ] || docker rm -f "$container" >/dev/null 2>&1 || true
    [ -z "$volume" ] || docker volume rm "$volume" >/dev/null 2>&1 || true
    container='' volume=''
}
trap 'clean; rm -rf "${files:?}"' EXIT

# Runs it like the documentation says to, with nothing that it doesn't need.
try() {
    local image=$1 platform=$2 url token
    token=$(openssl rand -hex 16)
    volume=$(docker volume create)
    container=$(docker create --platform "$platform" --read-only --cap-drop ALL \
        --security-opt no-new-privileges -p 127.0.0.1::8080 -v "$volume:/data" \
        -v "$files/alertfold.toml:/etc/alertfold/alertfold.toml:ro" \
        -e "TOKEN=$token" "$image")
    docker start "$container" >/dev/null

    wait_for_it() {
        url=http://$(docker port "$container" 8080/tcp | head -1)
        for _ in $(seq 1 60); do
            curl -fs -m 2 "$url/healthz" >/dev/null && return
            sleep 0.5
        done
        docker logs "$container" >&2
        die "$image does not answer"
    }
    wait_for_it
    grep -q '<div id="root"' <<<"$(curl -fsS -m 10 "$url/")" || die "$image has no pages"
    curl -fsS -m 10 -o /dev/null -H "Authorization: Bearer $token" \
        -H 'Content-Type: application/json' "$url/api/v1/events" -d '{
            "status": "firing", "key": "image", "nature": "outage",
            "severity": "critical", "title": "Test of the image"
        }'
    # It stops by itself, and the alert is still there afterwards.
    docker stop -t 30 "$container" >/dev/null
    [ "$(docker inspect -f '{{.State.ExitCode}}' "$container")" = 0 ] || die "$image did not stop well"
    docker start "$container" >/dev/null
    wait_for_it
    grep -q 'Test of the image' <<<"$(curl -fsS -m 10 "$url/api/v1/incidents?open=true")" ||
        die "$image lost its alert"
    clean
}

for arch in $platforms; do
    platform=linux/$arch image=alertfold:dev
    [ "$command" = build ] || image=alertfold:dev-$arch
    echo "== $platform"
    build --platform "$platform" --load -t "$image"
    try "$image" "$platform"
    trivy image --quiet --platform "$platform" --scanners vuln,secret \
        --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$image"
    echo "$image is correct: $(docker save --platform "$platform" "$image" | gzip -c | wc -c | awk '{ printf "%.1f MB", $1 / 1e6 }') to download"
done

if [ "$command" = publish ]; then
    # Everything comes from the cache of the builds above.
    build --platform linux/amd64,linux/arm64 --push -t "$name:$version" -t "$name:latest"
    echo "$name:$version is published"
fi
