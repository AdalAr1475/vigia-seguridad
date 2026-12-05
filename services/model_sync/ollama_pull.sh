#!/bin/sh
# Pull Ollama models into the shared volume. Runs only in profile `sync` (egress network, D-004).
set -eu
ollama serve >/tmp/ollama.log 2>&1 &
pid=$!
i=0
until ollama list >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -gt 60 ]; then echo "ollama did not start" >&2; cat /tmp/ollama.log >&2; exit 1; fi
  sleep 1
done
for m in $MODELS; do
  echo ">>> pulling $m"
  ollama pull "$m"
done
echo ">>> models in volume:"
ollama list
kill "$pid"
