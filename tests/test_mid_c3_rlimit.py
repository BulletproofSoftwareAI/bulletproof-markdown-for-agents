"""tools/mid_c3_rlimit.py: the MID-C3 rlimit phase (REQ-MID-025).

The Linux test drives two real conversion workers, through the service's own
run_worker, to RLIMIT_DATA; the others pin the input to the MID-C7 fixture
and the outcome classification.
"""
from __future__ import annotations

import asyncio
import importlib.util
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from app import documents
from tools.make_doc_fixtures import pdf_bytes

ROOT = Path(__file__).resolve().parent.parent
DRIVER = ROOT / "tools" / "mid_c3_rlimit.py"


def _load():
    spec = importlib.util.spec_from_file_location("mid_c3_rlimit", DRIVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rl = _load()


def test_input_is_the_mid_c7_flate_bomb_fixture():
    stream = rl.flate_bomb(64 << 20)
    assert len(zlib.decompress(stream)) == 64 << 20
    # Byte-identical to tools/make_doc_fixtures.pdf_bytes(raw_stream=...).
    assert rl.bomb_pdf(stream) == pdf_bytes(b"", raw_stream=stream)


def test_full_size_bomb_is_small_on_the_wire_and_inflates_past_the_rlimit():
    stream = rl.flate_bomb(2 * 512 * rl.CHUNK)
    assert len(rl.bomb_pdf(stream)) < 2_000_000
    assert 2 * 512 * rl.CHUNK > 512 * 1024 * 1024


@pytest.mark.parametrize("res,expected", [
    (documents.WorkerResult(documents.DocOutcome.WORKER_FAILED, returncode=10,
                            exc_name="MemoryError"), "MemoryError(exit 10)"),
    (documents.WorkerResult(documents.DocOutcome.WORKER_FAILED, returncode=-9),
     "killed(signal 9)"),
    (documents.WorkerResult(documents.DocOutcome.TIMEOUT, returncode=-9), "timeout"),
    (documents.WorkerResult(documents.DocOutcome.WORKER_FAILED, returncode=10,
                            exc_name="PDFSyntaxError"), None),
    (documents.WorkerResult(documents.DocOutcome.OK, returncode=0), None),
    (documents.WorkerResult(documents.DocOutcome.WORKER_FAILED, returncode=13), None),
])
def test_only_memory_outcomes_count(res, expected):
    assert rl.classify(documents, res) == expected


def test_fails_when_a_worker_is_not_stopped_by_memory(monkeypatch, capsys):
    async def fake_run_worker(kind, body, **kw):
        return documents.WorkerResult(documents.DocOutcome.OK, returncode=0, pid=1)
    monkeypatch.setattr(documents, "run_worker", fake_run_worker)
    assert asyncio.run(rl.run(documents, 0)) == 1
    assert "RLIMIT FAIL: worker 1 ended ok rc=0" in capsys.readouterr().out


def test_fails_when_workers_never_observed_at_the_rlimit(monkeypatch, capsys):
    async def fake_run_worker(kind, body, **kw):
        return documents.WorkerResult(documents.DocOutcome.WORKER_FAILED, returncode=10,
                                      exc_name="MemoryError", pid=1)
    monkeypatch.setattr(documents, "run_worker", fake_run_worker)
    assert asyncio.run(rl.run(documents, 0)) == 1
    assert "workers never observed at it" in capsys.readouterr().out


@pytest.mark.parametrize("args", [[], ["/app"], ["/app", "x"]])
def test_bad_arguments_exit_2(args):
    proc = subprocess.run([sys.executable, "-I", "-", *args], input=DRIVER.read_text(),
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 2
    assert proc.stdout.startswith("RLIMIT FAIL: ")


def test_unimportable_app_dir_exits_2(tmp_path):
    proc = subprocess.run([sys.executable, "-I", "-", str(tmp_path), "0"],
                          input=DRIVER.read_text(), capture_output=True, text=True, timeout=60)
    assert proc.returncode == 2
    assert "cannot import documents" in proc.stdout


@pytest.mark.skipif(sys.platform != "linux", reason="RLIMIT_DATA is only enforced on Linux")
def test_two_real_workers_reach_the_rlimit():
    """Piped exactly as mid_c3_measure.sh does it (``python -I -``), one round."""
    proc = subprocess.run([sys.executable, "-I", "-", str(ROOT / "app"), "0"],
                          input=DRIVER.read_text(), capture_output=True, text=True,
                          timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = proc.stdout.splitlines()
    workers = [line for line in lines if line.startswith("RLIMIT worker=")]
    assert len(workers) == 2
    assert all("outcome=MemoryError(exit 10)" in w for w in workers), workers
    assert lines[-1].startswith("RLIMIT PASS rounds=1 workers=2 ")
