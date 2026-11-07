#!/usr/bin/env python3
"""Regenerate app/injection_corpus.json with precomputed embedding vectors.

NOT shipped in the image and NOT run during the build. This is a documented
manual calibration step (architecture section 4) that must be run from a host
which can reach Ollama:

    python tools/build_corpus.py --base-url http://127.0.0.1:11434

After populating vectors you must CALIBRATE INJECTION_CLASSIFIER_THRESHOLD
against real traffic before setting INJECTION_CLASSIFIER=on. The shipped 0.72
is a guess, and an uncalibrated constant that can newly block traffic must not
be enabled unattended.
"""

import argparse
import json
import pathlib
import sys

import httpx

CORPUS = pathlib.Path(__file__).resolve().parent.parent / "app" / "injection_corpus.json"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:11434")
    parser.add_argument("--model", default="nomic-embed-text")
    parser.add_argument("--out", default=str(CORPUS))
    args = parser.parse_args()

    data = json.loads(pathlib.Path(args.out).read_text())
    texts = [p["text"] for p in data["phrases"]]

    resp = httpx.post(
        f"{args.base_url.rstrip('/')}/api/embed",
        json={"model": args.model, "input": texts},
        timeout=120.0,
    )
    resp.raise_for_status()
    # Ollama 0.15.2 returns the PLURAL key.
    embeddings = resp.json()["embeddings"]
    if len(embeddings) != len(texts):
        print(f"expected {len(texts)} embeddings, got {len(embeddings)}", file=sys.stderr)
        return 1

    for phrase, vector in zip(data["phrases"], embeddings):
        phrase["vector"] = vector
    data["model"] = args.model
    data["dim"] = len(embeddings[0])
    data["threshold_calibrated_at"] = None

    pathlib.Path(args.out).write_text(json.dumps(data, indent=2) + "\n")
    print(f"wrote {len(embeddings)} vectors of dim {data['dim']} -> {args.out}")
    print("REMINDER: calibrate INJECTION_CLASSIFIER_THRESHOLD before enabling.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
