#!/bin/sh
# Copy SHA256SUMS into both plugins' checksums.txt (the shims refuse anything else).
#   scripts/pin-checksums.sh dist/SHA256SUMS 0.1.0
set -eu
sums="${1:?SHA256SUMS}"; ver="${2:?version}"
for p in plugins/claude-code plugins/cursor; do
  { echo "# sha256  asset for v$ver, from the release's SHA256SUMS. The shim refuses a binary that does not match."
    cat "$sums"; } > "$p/scripts/checksums.txt"
  echo "$ver" > "$p/scripts/VERSION"
done

# deploy/mdm/agentwatch-mdm.sh: macOS and Linux assets, between the PINNED markers.
mdm=deploy/mdm/agentwatch-mdm.sh
if [ -f "$mdm" ]; then
  block=$(mktemp)
  {
    echo "AW_VERSION=\"$ver\""
    echo 'AW_SUMS="'
    grep -E 'agentwatch-[^ ]+-(darwin|linux)-' "$sums"
    echo '"'
  } > "$block"
  awk -v blk="$block" '
    /^# BEGIN PINNED/ { print; while ((getline l < blk) > 0) print l; skip = 1; next }
    /^# END PINNED/   { skip = 0 }
    !skip { print }' "$mdm" > "$mdm.new"
  chmod 755 "$mdm.new" && mv "$mdm.new" "$mdm"
  rm -f "$block"
fi

# deploy/mdm/agentwatch-mdm.ps1: the Windows asset.
ps1=deploy/mdm/agentwatch-mdm.ps1
if [ -f "$ps1" ]; then
  win=$(grep -E 'agentwatch-[^ ]+-windows-x64\.exe' "$sums" | cut -d' ' -f1)
  awk -v v="$ver" -v s="$win" '
    /^# BEGIN PINNED/ { print; print "$AwVersion = \"" v "\""; print "$AwSha256 = \"" s "\""; skip = 1; next }
    /^# END PINNED/   { skip = 0 }
    !skip { print }' "$ps1" > "$ps1.new"
  mv "$ps1.new" "$ps1"
fi
