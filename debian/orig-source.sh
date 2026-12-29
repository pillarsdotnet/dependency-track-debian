#!/bin/bash
# Fetch upstream's two release artefacts, verify them, and assemble the orig
# tarball dpkg-buildpackage expects:
#
#   dependency-track_<v>.orig.tar.gz
#       apiserver/dependency-track-apiserver.jar
#       frontend/...                the unpacked single-page application
#       sbom/apiserver.bom.json     upstream's own bill of materials
#       sbom/frontend.bom.json
#
# TWO REPOSITORIES, RELEASED IN LOCKSTEP. The server is published by
# DependencyTrack/dependency-track and the dashboard by
# DependencyTrack/frontend, both tagged with the same version. Fetching them
# from one version argument is what keeps a build from pairing a server with
# a dashboard that does not match it.
#
# THIS IS THE BEST-VERIFIED REPACK IN THIS ESTATE, because upstream publishes
# more than anyone else it packages. Three independent checks run below:
#
#   * UPSTREAM'S OWN checksums.txt, a release asset listing the sha256 of
#     each artefact. This is an assertion by the publisher about what it
#     meant to ship - the thing anki's packaging next door says it cannot
#     have, because Ankitects publishes no checksum file at all.
#   * GITHUB'S API DIGEST, reported per asset and computed by GitHub at
#     upload. It arrives from api.github.com over a separate connection from
#     the bytes, which come from the release CDN, so a substituted download
#     has to match a digest served by a different host.
#   * AN IN-TREE PIN in debian/upstream/checksums, checked last. The other
#     two both move if a release is deleted and re-uploaded; a committed sum
#     does not, so a retagged release fails here rather than passing quietly.
#
#   * UPSTREAM'S SLSA PROVENANCE, <asset>.intoto.jsonl, signed through
#     Sigstore and verified with cosign since 2026-12-29. This is the
#     strongest of the four and the only one that is not a statement about
#     bytes: it attests that a named workflow in a named repository at a
#     named tag produced this artefact. All three digest checks above pass
#     happily for a release an attacker published; this one does not.
#
# WHAT VERIFYING THE PROVENANCE COSTS, said plainly because it is a real
# cost: cosign fetches Sigstore's trust root from tuf-repo-cdn.sigstore.dev,
# so by default the build reaches one host it did not reach before. Measured
# with --network=none: verification fails outright without it, because the
# root is what the certificate chain is checked against.
#
# SET SIGSTORE_TUF_MIRROR TO REMOVE THAT HOST. Given a base URL serving a
# copy of the trust repository, this initialises cosign against it instead,
# and the CDN is never contacted. Mirroring TUF weakens nothing, which is
# the whole design: every file is signed, the client pins the root it starts
# from, and a mirror that substitutes a file fails signature verification
# rather than being believed - the CDN is itself such a mirror. The whole
# repository is 30 files and 110,000 bytes.
#
# SIGSTORE_ROOT_VERSION and SIGSTORE_ROOT_SHA256 pin which root to start
# from. Roots rotate - 16 existed on 2026-12-29, and 13, 14 and 15 had all
# expired - so the version is deliberately a pin that goes stale loudly
# rather than a "newest" that a mirror could choose for us, and the digest
# makes the fetch tamper-evident even against our own mirror.
#
# Usage: debian/orig-source.sh <upstream-version>   e.g. "5.2.3"
set -euo pipefail

version="${1:?usage: $0 <upstream-version>}"
here="$(cd "$(dirname "$0")" && pwd)"
sums="$here/upstream/checksums"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Fetch one asset from one repository and check it three ways.
#   $1 repository, $2 asset name, $3 destination path
fetch_asset() {
  local repo="$1" asset="$2" dest="$3"
  local api="https://api.github.com/repos/${repo}/releases/tags/${version}"
  local url="https://github.com/${repo}/releases/download/${version}/${asset}"
  local meta
  meta="$work/release-$(basename "$repo").json"

  echo "asking api.github.com for ${repo}'s published digest" >&2
  curl -fsSL --max-time 120 -H 'Accept: application/vnd.github+json' \
      -o "$meta" "$api"

  local want
  want="$(python3 -I - "$meta" "$asset" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    release = json.load(fh)
for asset in release.get("assets", []):
    if asset.get("name") == sys.argv[2]:
        digest = asset.get("digest") or ""
        print(digest.removeprefix("sha256:"))
        break
PY
)"
  test -n "$want" || {
    echo "the release API reports no digest for $asset" >&2; exit 1; }

  echo "fetching $asset" >&2
  curl -fsSL --max-time 900 -o "$dest" "$url"

  local got
  got="$(sha256sum "$dest" | cut -d' ' -f1)"
  test "$got" = "$want" || {
    echo "$asset does not match the digest GitHub published:" >&2
    echo "  fetched  $got" >&2
    echo "  expected $want" >&2
    exit 1; }
  echo "  matches GitHub's published digest" >&2
}

# Check an asset against upstream's own checksums.txt for that repository.
#   $1 repository, $2 asset name, $3 path on disk, $4 "optional" to allow
#   the file not to name it
check_upstream_sums() {
  local repo="$1" asset="$2" path="$3" optional="${4:-}"
  local base="https://github.com/${repo}/releases/download/${version}"
  local file
  file="$work/checksums-$(basename "$repo").txt"

  test -f "$file" || curl -fsSL --max-time 120 -o "$file" \
      "${base}/checksums.txt"

  # THE FILE IS SECTIONED BY ALGORITHM, and SHA1 comes first. Each asset is
  # listed three times, under "# SHA1", "# SHA256" and "# SHA512" headers,
  # so taking the first line that names the asset yields a 40-character
  # SHA-1 and the comparison fails with two values that look equally
  # plausible. Measured 2026-12-28, on the first run of this script. The
  # section is therefore tracked, and only the SHA256 one is read.
  #
  # Upstream also publishes SHA512, which is stronger. SHA256 is used here
  # so that all three checks and the committed pin compare the same digest;
  # GitHub's API reports sha256 and nothing else.
  local want
  want="$(awk -v a="$asset" '
      /^#[[:space:]]*SHA256[[:space:]]*$/ { in256 = 1; next }
      /^#/                                { in256 = 0; next }
      in256 && ($2 == a || $2 == "*" a)   { print $1 }
    ' "$file" | head -1)"
  if [ -z "$want" ]; then
    if [ "$optional" = "optional" ]; then
      echo "  note: upstream's checksums.txt does not name $asset" >&2
      return 0
    fi
    echo "upstream's checksums.txt names no $asset" >&2
    exit 1
  fi

  local got
  got="$(sha256sum "$path" | cut -d' ' -f1)"
  test "$got" = "$want" || {
    echo "$asset does not match upstream's own checksums.txt:" >&2
    echo "  fetched  $got" >&2
    echo "  expected $want" >&2
    exit 1; }
  echo "  matches upstream's own checksums.txt" >&2
}

# Point cosign at a mirror of the trust repository, if one was named. Runs
# at most once; with SIGSTORE_TUF_MIRROR unset it does nothing and cosign
# uses its own default, which is the public CDN.
init_trust_root() {
  test -n "${SIGSTORE_TUF_MIRROR:-}" || return 0
  test -z "${trust_root_ready:-}" || return 0

  local root="$work/sigstore-root.json"
  local url="${SIGSTORE_TUF_MIRROR%/}/${SIGSTORE_ROOT_VERSION}.root.json"
  echo "initialising the trust root from $url" >&2
  curl -fsSL --max-time 120 -o "$root" "$url" || {
    echo "FATAL: the trust mirror has no root ${SIGSTORE_ROOT_VERSION}" >&2
    echo "       Roots rotate. Read the mirror for the newest and update" >&2
    echo "       SIGSTORE_ROOT_VERSION and SIGSTORE_ROOT_SHA256." >&2
    exit 1; }
  echo "$SIGSTORE_ROOT_SHA256  $root" | sha256sum -c - >/dev/null || {
    echo "the trust root does not match its pin:" >&2
    echo "  fetched  $(sha256sum "$root" | cut -d" " -f1)" >&2
    echo "  expected $SIGSTORE_ROOT_SHA256" >&2
    exit 1; }

  cosign initialize --mirror "$SIGSTORE_TUF_MIRROR" --root "$root" >&2
  trust_root_ready=yes
}

# Verify one asset's SLSA provenance.
#   $1 repository, $2 asset name, $3 path to the fetched asset
verify_provenance() {
  local repo="$1" asset="$2" path="$3"
  local base="https://github.com/${repo}/releases/download/${version}"
  local bundle="$work/${asset}.intoto.jsonl"

  echo "verifying ${asset}'s provenance" >&2
  curl -fsSL --max-time 120 -o "$bundle" "${base}/${asset}.intoto.jsonl"

  init_trust_root

  # NO --new-bundle-format, deliberately. The archive carries cosign 2.6.2
  # on resolute and 3.1.1 on stonking, and the flag is required by neither:
  # measured 2026-12-29, both versions verify this bundle with it and
  # without, and 3.1.1 prints a deprecation warning when it is given. One
  # invocation therefore works on both series, which is what the two legs of
  # this build need.
  #
  # THE IDENTITY IS THE POINT. Without --certificate-identity-regexp cosign
  # checks that something signed the artefact, not that upstream did; the
  # pattern pins the signer to a workflow in upstream's own repository, and
  # the issuer pins it to GitHub's Actions OIDC provider. Proved by making
  # each fail on purpose: a regexp naming another repository is refused with
  # the real SAN quoted back, and one byte appended to the artefact is
  # refused with "provided artifact digests do not match digests in
  # statement".
  cosign verify-blob-attestation \
      --bundle "$bundle" \
      --certificate-identity-regexp \
        "^https://github\.com/${repo}/\.github/workflows/" \
      --certificate-oidc-issuer \
        "https://token.actions.githubusercontent.com" \
      --type slsaprovenance1 \
      "$path" >&2
  echo "  provenance verified: built by ${repo}'s own workflow" >&2
}

server_repo="DependencyTrack/dependency-track"
front_repo="DependencyTrack/frontend"
server_asset="dependency-track-apiserver-dist.tar.gz"
front_asset="frontend-dist.zip"

fetch_asset "$server_repo" "$server_asset" "$work/$server_asset"
check_upstream_sums "$server_repo" "$server_asset" "$work/$server_asset"
verify_provenance "$server_repo" "$server_asset" "$work/$server_asset"

fetch_asset "$front_repo" "$front_asset" "$work/$front_asset"
check_upstream_sums "$front_repo" "$front_asset" "$work/$front_asset"
verify_provenance "$front_repo" "$front_asset" "$work/$front_asset"

# Upstream's own bills of material, one per repository, fetched to distinct
# names because both assets are called bom.json. The server's IS named in
# its checksums.txt and the frontend's is NOT - checked, not assumed - so
# the second is allowed to fall back to GitHub's digest and the committed
# pin alone.
fetch_asset "$server_repo" "bom.json" "$work/apiserver.bom.json"
check_upstream_sums "$server_repo" "bom.json" "$work/apiserver.bom.json"
fetch_asset "$front_repo" "bom.json" "$work/frontend.bom.json"
check_upstream_sums "$front_repo" "bom.json" "$work/frontend.bom.json" \
  optional

# THE IN-TREE PIN, checked last and accumulating one line per asset per
# version rather than being overwritten. The asset names here are rewritten
# to carry the version, because upstream's are not versioned and four
# releases would otherwise collide on two names. "--ignore-missing" is what
# lets one file describe every version this repository has packaged.
( cd "$work"
  cp "$server_asset" "dt-apiserver-${version}.tar.gz"
  cp "$front_asset" "dt-frontend-${version}.zip"
  cp apiserver.bom.json "dt-apiserver-bom-${version}.json"
  cp frontend.bom.json "dt-frontend-bom-${version}.json" )

if [ -s "$sums" ]; then
  echo "checking the committed sums" >&2
  ( cd "$work" \
      && sha256sum --check --ignore-missing --strict "$sums" )
else
  echo "no committed sums yet; recording these" >&2
fi

# RECORD THIS VERSION'S SUMS if they are not already there. Appended rather
# than rewritten, so the file stays a record of every release this repository
# has packaged and a re-fetch of an older one is still checked.
( cd "$work"
  for pair in \
      "dt-apiserver-${version}.tar.gz" \
      "dt-frontend-${version}.zip" \
      "dt-apiserver-bom-${version}.json" \
      "dt-frontend-bom-${version}.json"; do
    if ! grep -q "  ${pair}\$" "$sums" 2>/dev/null; then
      sha256sum "$pair" >> "$sums"
      echo "recorded $pair" >&2
    fi
  done )

# Assemble the payload.
payload="$work/dependency-track-${version}"
mkdir -p "$payload/apiserver" "$payload/frontend" "$payload/sbom"

# THE JAR IS NOT SELF-CONTAINED, and this is the whole reason the server
# payload is a directory rather than a file. The jar is 3.8 MB of
# Dependency-Track against 86 MB of distribution; its manifest carries a
# relative Class-Path naming 237 jars under lib/, resolved against the jar's
# own location. Packaging the jar alone produces a service that installs
# cleanly and dies at startup on a missing class - measured 2026-12-28, when
# the first version of this script did exactly that and the 3.8 MB figure
# was what gave it away.
#
# UPSTREAM'S TARBALL HAS NO TOP-LEVEL DIRECTORY: it unpacks the jar and lib/
# straight into the current directory, so it is given one here rather than
# being allowed to scatter into $work.
mkdir -p "$work/server-unpacked"
tar -xzf "$work/$server_asset" -C "$work/server-unpacked"

# The jar is located rather than read from a fixed path, and the whole
# directory holding it is what gets copied, so the Class-Path keeps
# resolving whatever depth upstream moves it to.
jar_path="$(find "$work/server-unpacked" -name '*apiserver*.jar' -type f \
  | head -1)"
test -n "$jar_path" || {
  echo "no apiserver jar inside $server_asset" >&2; exit 1; }
cp -a "$(dirname "$jar_path")/." "$payload/apiserver/"
test -d "$payload/apiserver/lib" || {
  echo "no lib/ beside the jar; its Class-Path would not resolve" >&2
  exit 1; }

# The frontend zip unpacks to a "dist" directory; its contents, not the
# directory, are what the package installs.
mkdir -p "$work/front-unpacked"
unzip -q "$work/$front_asset" -d "$work/front-unpacked"
front_src="$work/front-unpacked/dist"
test -d "$front_src" || front_src="$work/front-unpacked"
cp -a "$front_src/." "$payload/frontend/"

cp "$work/apiserver.bom.json" "$payload/sbom/apiserver.bom.json"
cp "$work/frontend.bom.json" "$payload/sbom/frontend.bom.json"

# TWO LEVELS UP, not one: the orig belongs beside the source tree rather than
# inside it, which is both dpkg's convention and where .forgejo/build-check
# looks for it. One level up builds cleanly by hand and fails in CI with
# "apiserver/... is missing from the orig tarball", because the tarball was
# written where nothing unpacks it. Measured 2026-12-28.
orig="$here/../../dependency-track_${version}.orig.tar.gz"
tar --create --gzip --file "$orig" \
  --directory "$work" "dependency-track-${version}"
echo "wrote $(basename "$orig")" >&2
