#!/bin/sh
# Download pinned Hugging Face repos (repo@revision) into the shared HF cache volume.
# Runs only in profile `sync` (egress network, D-004).
set -eu
pip install --quiet --no-cache-dir "huggingface_hub==2.6.0"
for spec in $HF_REPOS; do
  repo="${spec%@*}"
  rev="${spec#*@}"
  echo ">>> downloading $repo @ $rev"
  if [ "$repo" = "protectai/deberta-v3-base-prompt-injection-v2" ]; then
    hf download "$repo" onnx/model.onnx onnx/config.json onnx/tokenizer.json --revision "$rev"
  else
    hf download "$repo" --revision "$rev"
  fi
done
