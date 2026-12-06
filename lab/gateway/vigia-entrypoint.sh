#!/bin/sh
# Load the nftables ruleset (needs CAP_NET_ADMIN in the gateway's own network namespace),
# then drop all privileges and hand over to the stock CRS entrypoint as the nginx user.
# The container's bounding set is already limited by compose (cap_drop ALL + NET_ADMIN/SETUID/SETGID); switching to a
# non-root uid clears the effective/permitted sets, and no ambient caps are set, so nginx runs with zero capabilities.
set -eu
nft -f /etc/vigia/nftables.conf
echo "vigia-entrypoint: nftables loaded"
exec setpriv --reuid=nginx --regid=nginx --init-groups --inh-caps=-all \
  /docker-entrypoint.sh "$@"
