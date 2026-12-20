#!/usr/bin/env bash
# Builds the lab guest into public/lab/vm: the BIOS files, the root file system
# as content-addressed chunks, and a saved state of the booted machine.
# Needs Docker, Bun and Python 3 (3.14, or the zstandard module; PYTHON picks
# the interpreter). Takes a few minutes.
set -euo pipefail
cd "$(dirname "$0")"

# BIOS images from the v86 repository, at a pinned commit
V86_COMMIT=3d290f2fcdde31e41a70374fc87fc6ba19bc6849
OUT=../../public/lab/vm
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

rm -rf "$OUT" && mkdir -p "$OUT/rootfs"
for f in seabios.bin vgabios.bin; do
  curl -fsSL -o "$OUT/$f" "https://raw.githubusercontent.com/copy/v86/$V86_COMMIT/bios/$f"
done

# DOCKER_BUILD_ARGS: extra flags, such as a proxy or a CA secret behind a firewall
# shellcheck disable=SC2086
docker build . --platform linux/386 --tag detection-studio-lab ${DOCKER_BUILD_ARGS:-}
docker rm -f detection-studio-lab >/dev/null 2>&1 || true
docker create --platform linux/386 --name detection-studio-lab detection-studio-lab >/dev/null
docker export detection-studio-lab -o "$WORK/rootfs.tar"
docker rm detection-studio-lab >/dev/null
tar -f "$WORK/rootfs.tar" --delete ".dockerenv" || true
# Docker owns these two files while the image builds and exports them empty
mkdir -p "$WORK/late/etc"
echo lab > "$WORK/late/etc/hostname"
echo "127.0.0.1 lab localhost" > "$WORK/late/etc/hosts"
tar -f "$WORK/rootfs.tar" --delete etc/hostname etc/hosts
tar -f "$WORK/rootfs.tar" --append --owner=0 --group=0 -C "$WORK/late" etc/hostname etc/hosts

"${PYTHON:-python3}" tools/fs2json.py --zstd --out "$OUT/fs.json" "$WORK/rootfs.tar"
"${PYTHON:-python3}" tools/copy-to-sha256.py --zstd "$WORK/rootfs.tar" "$OUT/rootfs"

# Boot it once and save the state, so the page starts in about a second
[ -n "${SKIP_STATE:-}" ] || bun build-state.ts "$OUT"
du -sh "$OUT"
