"""Offline inference for the pinned D-003 model; one worker bounds CPU and memory."""

import json
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
MODEL = Path("/models/hub/models--protectai--deberta-v3-base-prompt-injection-v2/snapshots") / REVISION / "onnx"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/healthz" else 404)
        self.end_headers()

    def do_POST(self):
        try:
            if self.path != "/scan":
                self.send_error(404)
                return
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 1048576:
                self.send_error(413)
                return
            text = json.loads(self.rfile.read(size))["text"]
            if not isinstance(text, str):
                raise ValueError("expected text")
            try:
                tokenizer, session, injection_index = load_model()
            except FileNotFoundError:
                self.send_error(503, "Model sync required")
                return
            first = tokenizer.encode(text)
            score = 0.0
            for chunk in [first, *first.overflowing]:
                inputs = {
                    "input_ids": chunk.ids,
                    "attention_mask": chunk.attention_mask,
                    "token_type_ids": chunk.type_ids,
                }
                logits = session.run(
                    None, {i.name: np.asarray([inputs[i.name]], dtype=np.int64) for i in session.get_inputs()}
                )[0][0]
                exp = np.exp(logits - np.max(logits))
                score = max(score, float(exp[injection_index] / exp.sum()))
            body = json.dumps({"score": score, "revision": REVISION}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ValueError, KeyError, TypeError):
            self.send_error(400)

    def log_message(self, fmt, *args):
        pass


@lru_cache(maxsize=1)
def load_model():
    labels = json.loads((MODEL / "config.json").read_text())["id2label"]
    injection_index = next(int(k) for k, v in labels.items() if v.upper() == "INJECTION")
    tokenizer = Tokenizer.from_file(str(MODEL / "tokenizer.json"))
    tokenizer.no_padding()
    tokenizer.enable_truncation(max_length=512, stride=32)
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    opts.enable_cpu_mem_arena = False
    opts.enable_mem_pattern = False
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC
    opts.add_session_config_entry("session.disable_prepacking", "1")
    session = ort.InferenceSession(str(MODEL / "model.onnx"), opts, providers=["CPUExecutionProvider"])
    return tokenizer, session, injection_index


if __name__ == "__main__":
    if (MODEL / "model.onnx").is_file():
        load_model()
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104 - internal Compose network only
