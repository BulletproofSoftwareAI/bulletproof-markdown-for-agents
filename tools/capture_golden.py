#!/usr/bin/env python3
"""Capture golden-master responses from a given checkout of app/main.py.

Run against a git worktree of the PRE-CHANGE commit to produce the baseline:

    git worktree add /tmp/mfa-base <pre-change-revision>
    python tools/capture_golden.py --app-dir /tmp/mfa-base/app \
        --out tests/golden/baseline.json

The point of capturing from a real worktree rather than hand-writing expected
values is that a hand-written baseline only encodes what the author BELIEVED
the old behaviour was.
"""

import argparse
import base64
import importlib
import json
import os
import pathlib
import socket
import sys

import httpx
import respx
from fastapi.testclient import TestClient

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from golden_cases import BASE_ENV, CASES, ENVIRONMENTS, VOLATILE_HEADERS  # noqa: E402

PUBLIC_IP = "93.184.216.34"


def _fake_getaddrinfo(host, *args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, 0))]


def _load_main(app_dir: str):
    sys.path.insert(0, str(pathlib.Path(app_dir).resolve()))
    for name in ("main", "injection"):
        sys.modules.pop(name, None)
    sys.modules.pop("app.main", None)
    import main  # noqa: PLC0415
    return importlib.reload(main)


def _serialise(response) -> dict:
    headers = {
        k.lower(): v for k, v in response.headers.items()
        if k.lower() not in VOLATILE_HEADERS
    }
    return {
        "status": response.status_code,
        "headers": dict(sorted(headers.items())),
        "body_b64": base64.b64encode(response.content).decode(),
    }


def capture(app_dir: str, extra_env: dict) -> dict:
    socket.getaddrinfo = _fake_getaddrinfo
    results = {}
    for env_name, env in ENVIRONMENTS.items():
        cases = [c for c in CASES if c["env"] == env_name]
        if not cases:
            continue
        os.environ.update(BASE_ENV)
        os.environ.update(env)
        os.environ.update(extra_env)
        main = _load_main(app_dir)
        for case in cases:
            with respx.mock(assert_all_called=False) as router:
                for url, status, body, ct in case["routes"]:
                    router.get(url).mock(
                        return_value=httpx.Response(status, text=body, headers=ct)
                    )
                with TestClient(main.app) as client:
                    for _ in range(case["repeat"]):
                        response = client.request(
                            case["method"], case["path"], headers=case["headers"]
                        )
            results[case["name"]] = _serialise(response)
    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--app-dir", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--env", action="append", default=[],
        help="extra KEY=VALUE applied to every case (e.g. INJECTION_DETECTION=off)",
    )
    args = parser.parse_args()

    extra = dict(pair.split("=", 1) for pair in args.env)
    results = capture(args.app_dir, extra)

    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    print(f"captured {len(results)} cases -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
