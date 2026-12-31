#!/usr/bin/env bash
# Build a loadable amd64 image from the checked-out revision; test the saved
# image with the bundle's Compose configuration before creating the archive.
set -euo pipefail
tag="${1:?usage: build-linux-release.sh vX.Y.Z NEW_OUTPUT_DIR}"
out="${2:?supply a new output directory}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
test "$(uname -sm)" = 'Linux x86_64'
root="$(git rev-parse --show-toplevel)"
cd "$root"
revision="$(git rev-parse 'HEAD^{commit}')"
test "$(git rev-parse "refs/tags/$tag^{commit}")" = "$revision"
test -z "$(git status --porcelain --untracked-files=normal)"
version="${tag#v}"
test "$(python -c 'from veritygate import __version__; print(__version__)')" = "$version"
test ! -e "$out"; mkdir -p "$out"; out="$(cd "$out" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf -- "$tmp"' EXIT
bundle="VerityGate-$version-Linux-amd64-Docker"
dir="$tmp/$bundle"; mkdir -p "$dir/docker"
image="veritygate:$version"
# Do not inadvertently replace any existing user image on a reused builder.
if docker image inspect "$image" > /dev/null 2>&1; then
  echo "The release tag is already loaded locally. Use a clean release builder." >&2
  exit 1
fi
# Only tracked input; .dockerignore adds a second, narrower build allowlist.
mkdir "$tmp/source"; git archive "$revision" | tar -x -C "$tmp/source"
docker build --platform linux/amd64 --label "org.opencontainers.image.revision=$revision" \
  --label "org.opencontainers.image.version=$version" --tag "$image" "$tmp/source"
test "$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$image")" = linux/amd64
id="$(docker image inspect -f '{{.Id}}' "$image")"
docker image save -o "$dir/image.tar" "$image"
cp "$tmp/source/docker/chromium-seccomp.json" "$tmp/source/docker/LICENSE-MOBY-APACHE-2.0" "$dir/docker/"
cp "$tmp/source/docker/START-HERE.md" "$dir/"
python - "$tmp/source/compose.yaml" "$dir/compose.yaml" "$image" <<'PY'
from pathlib import Path
import sys
src, dst, image = sys.argv[1:]
text = Path(src).read_text(encoding='utf-8')
needle = '    build: .\n'
if text.count(needle) != 1:
    raise SystemExit('unknown Compose build configuration')
Path(dst).write_text(text.replace(needle, f'    image: {image}\n    pull_policy: never\n'), encoding='utf-8')
PY
printf 'tag=%s\nrevision=%s\nplatform=linux/amd64\nimage=%s\nimage_id=%s\n' "$tag" "$revision" "$image" "$id" > "$dir/BUILD-INFO.txt"
# Test the same bytes and policy sent to users, not a second build.
docker image rm "$image"; docker image load -i "$dir/image.tar"
test "$(docker image inspect -f '{{.Id}}' "$image")" = "$id"
test "$(docker image inspect -f '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$image")" = "$revision"
docker compose --project-directory "$dir" -f "$dir/compose.yaml" config -q
python -m qa.platform_smoke --mode docker --docker-bundle "$dir" \
  --expected-version "$version" --out "$tmp/result.json" --log-dir "$tmp/diagnostics"
python - "$tmp/result.json" "$dir/VERIFICATION.json" "$revision" <<'PY'
import json, sys
from pathlib import Path
src, dst, rev = sys.argv[1:]
r = json.loads(Path(src).read_text(encoding='utf-8'))
assert r['passed'] and r['mode'] == 'docker' and r['container_uid'] == 10001
assert r['restart']['preserved_reports_with_evidence'] >= 4
# Only publish a concise outcome, never runner paths, logs, or project data.
summary = {'passed': True, 'version': r['app_version'], 'commit': rev, 'platform': 'linux/amd64',
           'method': 'docker save, docker load, offline Compose, Mock functional browser fixtures',
           'non_root_uid': r['container_uid'], 'fixture_outcomes_match_oracle': True,
           'restart_preserved_reports_and_evidence': r['restart']['preserved_reports_with_evidence']}
Path(dst).write_text(json.dumps(summary, indent=2)+'\n', encoding='utf-8')
PY
(cd "$dir" && sha256sum image.tar compose.yaml docker/chromium-seccomp.json docker/LICENSE-MOBY-APACHE-2.0 START-HERE.md BUILD-INFO.txt VERIFICATION.json > CONTENTS.sha256)
tar -C "$tmp" -cf - "$bundle" | gzip -1n > "$out/$bundle.tar.gz"
(cd "$out" && sha256sum "$bundle.tar.gz" > "$bundle.tar.gz.sha256")
test "$(stat -c%s "$out/$bundle.tar.gz")" -lt 2147483648
echo "Verified release bundle: $bundle.tar.gz"
