#!/usr/bin/env bash
# Extract the source code of the lab targets from their pinned images into data/targets/<asset> (not versioned).
# Scanning the code inside the running image (instead of a separately downloaded checkout) guarantees that findings
# refer to exactly the code that the lab executes (docs/DECISIONS.md D-019). No egress: the images are already pulled.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT=data/targets
IMAGES=$(docker compose -f docker-compose.yml --profile lab config --images 2>/dev/null)

image_of() { grep -E "^$1(:|@)" <<<"$IMAGES" | head -n1; }

extract() {  # asset image src_dir [tar --exclude patterns...]
  local asset=$1 image=$2 src=$3 cid top
  shift 3
  [ -n "$image" ] || { echo "no image for $asset"; exit 1; }
  rm -rf "$OUT/$asset" && mkdir -p "$OUT/$asset"
  cid=$(docker create "$image")
  top=$(basename "$src")
  # Streamed as tar and filtered: node_modules (with its symlinks) never touches the host file system,
  # which keeps the script portable to Windows checkouts. Dependencies are read from the lockfile instead.
  docker cp "$cid:$src" - | tar -x -C "$OUT/$asset" --strip-components=1 "${@/#/--exclude=$top/}" || { docker rm "$cid" >/dev/null; exit 1; }
  docker rm "$cid" >/dev/null
  printf '%s\n' "$image" > "$OUT/$asset/.vigia-image"
  echo "$asset <- $image:$src ($(find "$OUT/$asset" -type f | wc -l) files)"
}

# Build artefacts duplicate the TypeScript sources and would double every SAST finding; the upstream bom.json is
# dropped so that the SBOM is always produced by Syft from package-lock.json.
extract juice-shop "$(image_of bkimminich/juice-shop)" /juice-shop   node_modules build frontend/dist frontend/node_modules bom.json
extract dvwa "$(image_of vulnerables/web-dvwa)" /var/www/html
