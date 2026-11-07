"""Containment of the conversion child (markitdown spec §4.3.2, §4.3.5, §15;
REQ-MID-007, 008, 023).

Each probe runs ``app/doc_worker.py`` functions in a FRESH interpreter so the
limits, hooks and seccomp filter never touch the test process. Linux-only
properties (RLIMIT_DATA, oom_score_adj, seccomp) are skipped elsewhere; on
Linux they are authoritative, and the built image's ``--selftest`` repeats
them on the deploy host.
"""

import asyncio
import json
import os
import pathlib
import subprocess
import sys
import time

import pytest

from app import documents, doc_worker
from tests.conftest import doc_fixture

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = REPO / "app"
WORKER = APP / "doc_worker.py"
linux_only = pytest.mark.skipif(sys.platform != "linux",
                                reason="Linux-only containment property")


def _probe(code: str, *, check: bool = False, stdin: bytes = b"") -> subprocess.CompletedProcess:
    """Run ``code`` in ``python -I`` with doc_worker importable, under the
    exact environment run_worker gives a real child (MALLOC_ARENA_MAX etc.
    are load-bearing under RLIMIT_DATA)."""
    prelude = f"import sys; sys.path.insert(0, {str(APP)!r}); import doc_worker as w\n"
    return subprocess.run([sys.executable, "-I", "-c", prelude + code], input=stdin,
                          capture_output=True, timeout=120, check=check,
                          env=documents.worker_env())


def _run_worker(*argv: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(WORKER), *argv], input=stdin,
                          capture_output=True, timeout=120, env=documents.worker_env())


# ------------------------------------------------------------------ rlimits


@linux_only
def test_worker_rlimit_data_enforced():
    res = _probe("w.apply_rlimits(256, 30)\n"
                 "try:\n    bytearray(600 << 20)\n    print('ALLOCATED')\n"
                 "except MemoryError:\n    print('MemoryError')\n")
    assert res.stdout.strip() == b"MemoryError", res


def test_worker_fsize_zero(tmp_path):
    target = tmp_path / "x"
    res = _probe("import errno\nw.apply_rlimits(256, 30)\n"
                 f"fh = open({str(target)!r}, 'wb')\n"
                 "try:\n    fh.write(b'x' * 10); fh.flush(); print('WROTE')\n"
                 "except OSError as e:\n    print('EFBIG' if e.errno == errno.EFBIG else e.errno)\n")
    assert res.stdout.strip() == b"EFBIG", res
    assert target.stat().st_size == 0


def test_worker_rlimit_values():
    code = ("import json, resource\nw.apply_rlimits(256, 30)\n"
            "print(json.dumps({n: resource.getrlimit(getattr(resource, n)) for n in"
            " ('RLIMIT_CPU', 'RLIMIT_FSIZE', 'RLIMIT_NOFILE', 'RLIMIT_CORE')}))")
    limits = json.loads(_probe(code, check=True).stdout)
    assert limits == {"RLIMIT_CPU": [30, 35], "RLIMIT_FSIZE": [0, 0],
                      "RLIMIT_NOFILE": [64, 64], "RLIMIT_CORE": [0, 0]}


@linux_only
def test_worker_rlimit_failure_is_fatal_on_linux():
    """strict=True on Linux: an unsettable limit raises (the caller exits 13)."""
    res = _probe("import resource\n"
                 "resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))\n"
                 "try:\n    w.apply_rlimits(256, 30)\n    print('APPLIED')\n"
                 "except (OSError, ValueError):\n    print('RAISED')\n")
    assert res.stdout.strip() == b"RAISED", res


@linux_only
def test_worker_oom_score_adj():
    res = _probe("w.raise_oom_score(); print(open('/proc/self/oom_score_adj').read().strip())",
                 check=True)
    assert res.stdout.strip() == b"1000"


# --------------------------------------------------------------- audit hook


def test_worker_audit_hook_blocks_socket_connect():
    res = _probe(
        "import socket\nw.install_audit_hook()\nout = []\n"
        "for fn in (lambda: socket.create_connection(('1.1.1.1', 53), timeout=1),\n"
        "           lambda: socket.socket().connect(('127.0.0.1', 9)),\n"
        "           lambda: socket.getaddrinfo('example.org', 80)):\n"
        "    try:\n        fn(); out.append('ALLOWED')\n"
        "    except PermissionError:\n        out.append('BLOCKED')\n"
        "print(','.join(out))\n")
    assert res.stdout.strip() == b"BLOCKED,BLOCKED,BLOCKED", res


def test_worker_audit_hook_blocks_subprocess():
    # os.system / os.execv / os.fork below are the audit events under test:
    # the hook raises before any of them runs, and the command is a constant.
    res = _probe(
        "import ctypes, os, subprocess\nw.install_audit_hook()\nout = []\n"
        "for fn in (lambda: subprocess.run(['true']), lambda: os.system('true'),\n"
        "           lambda: os.execv('/bin/true', ['true']), lambda: os.fork(),\n"
        "           lambda: ctypes.CDLL('libc.so.6')):\n"
        "    try:\n        fn(); out.append('ALLOWED')\n"
        "    except PermissionError:\n        out.append('BLOCKED')\n"
        "print(','.join(out))\n")
    assert res.stdout.strip() == b"BLOCKED,BLOCKED,BLOCKED,BLOCKED,BLOCKED", res


def test_worker_env_is_minimal(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("SECRET_TOKEN", "do-not-leak")
    monkeypatch.setenv("PYTHONPATH", "/nonexistent")

    def _argv(kind, mem_mb, cpu_soft, max_output):
        return [sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"]

    res = asyncio.run(documents.run_worker("pdf", b"%PDF-", timeout=30, max_output=100_000,
                                           mem_mb=64, argv_factory=_argv))
    env = json.loads(res.output)
    allowed = set(documents.worker_env())
    # macOS CoreFoundation may add this one at interpreter start.
    extra = set(env) - allowed - {"__CF_USER_TEXT_ENCODING"}
    assert extra == set(), extra
    assert env["PATH"].startswith("/opt/venv/bin")
    assert "HTTP_PROXY" not in env and "SECRET_TOKEN" not in env and "PYTHONPATH" not in env


def test_worker_argv_is_isolated_mode():
    argv = documents._worker_argv("docx", 512, 25, 2_000_000)
    assert argv[:3] == [sys.executable, "-I", documents.WORKER_PATH]
    assert argv[3:] == ["docx", "512", "25", "2000000"]
    assert documents.cpu_soft_limit(20.0) == 25 and documents.cpu_soft_limit(0.5) == 6


# ---------------------------------------------------------------- exit codes


@pytest.mark.parametrize("argv", [
    ["zip", "512", "25", "1000"], ["pdf", "x", "25", "1000"], ["pdf", "512", "25"],
    ["pdf", "0", "25", "1000"], [],
])
def test_unknown_kind_exit_12(argv):
    assert _run_worker(*argv).returncode == documents.EXIT_BAD_ARGV


def test_real_worker_exit_codes():
    ok = _run_worker("pdf", "512", "25", "2000000", stdin=doc_fixture("minimal.pdf"))
    assert ok.returncode == 0, ok.stderr
    assert b"Quarterly report" in ok.stdout
    over = _run_worker("pdf", "512", "25", "5", stdin=doc_fixture("minimal.pdf"))
    assert over.returncode == documents.EXIT_OUTPUT_TOO_LARGE and over.stdout == b""
    bad = _run_worker("docx", "512", "25", "2000000", stdin=b"PK\x03\x04garbage")
    assert bad.returncode == documents.EXIT_EXCEPTION
    # stderr carries ONLY the class name: library noise (onnxruntime prints a
    # telemetry warning at import) goes to /dev/null, not the status channel.
    assert bad.stderr == b"BadZipFile", bad.stderr
    assert bad.stdout == b""


@pytest.mark.skipif(sys.platform == "linux", reason="non-Linux path")
def test_sandbox_skipped_off_linux():
    """macOS dev: no seccomp is attempted; conversion still works."""
    assert doc_worker.IS_LINUX is False
    res = _run_worker("docx", "512", "25", "2000000", stdin=doc_fixture("minimal.docx"))
    assert res.returncode == 0 and b"Annual Summary" in res.stdout


# ------------------------------------------------------------------ seccomp


@linux_only
def test_seccomp_sandbox_properties():
    """MID-C1: socket EPERM, kill(parent) EPERM, fork fails, clone3 ENOSYS,
    threads still work, NO_NEW_PRIVS set, seccomp mode 2."""
    res = _probe("w.install_sandbox()\nprint(w._check_seccomp() or 'OK')\n")
    assert res.stdout.strip() == b"OK", res


@linux_only
def test_seccomp_blocks_exec_and_signals_to_others():
    res = _probe(
        "import os, signal, socket, subprocess\nw.install_sandbox()\nout = []\n"
        "for fn in (lambda: os.execv('/bin/true', ['true']),\n"
        "           lambda: os.kill(1, 0),\n"
        "           lambda: socket.socketpair(),\n"
        "           lambda: subprocess.run(['true'])):\n"
        "    try:\n        fn(); out.append('ALLOWED')\n"
        "    except OSError:\n        out.append('BLOCKED')\n"
        "os.kill(os.getpid(), 0); out.append('SELF_OK')\n"
        "print(','.join(out))\n")
    assert res.stdout.strip() == b"BLOCKED,BLOCKED,BLOCKED,BLOCKED,SELF_OK", res


@linux_only
def test_seccomp_install_failure_exits_13():
    """Fail closed: if the binding cannot load, a real conversion refuses."""
    res = _probe(
        "sys.modules['pyseccomp'] = None\n"
        "sys.argv = ['doc_worker.py', 'pdf', '512', '25', '2000000']\n"
        "raise SystemExit(w.run(sys.argv[1:]))\n",
        stdin=doc_fixture("minimal.pdf"))
    assert res.returncode == documents.EXIT_SANDBOX, res
    assert res.stdout == b""


@linux_only
def test_real_worker_converts_inside_the_sandbox():
    res = _run_worker("xlsx", "512", "25", "2000000", stdin=doc_fixture("minimal.xlsx"))
    assert res.returncode == 0, res.stderr
    assert b"## Summary" in res.stdout


def test_foreign_pid_blocks_cover_exactly():
    """The MASKED_EQ blocks plus `pid > me` match every pid except 0 and me."""
    for me in [*range(1, 260), 4096, 4097, 32768, 4_194_303]:
        blocks = doc_worker.foreign_pid_blocks(me)
        assert len(blocks) <= 2 * me.bit_length()
        probe = range(0, me + 3) if me < 260 else (0, 1, 2, 3, me // 2, me - 1, me, me + 1)
        for x in probe:
            hit = x > me or any(x & mask == value for mask, value in blocks)
            assert hit == (x not in (0, me)), (me, x)


def test_new_denied_syscalls_listed():
    for name in ("bpf", "userfaultfd", "setns", "unshare", "kcmp", "keyctl",
                 "process_mrelease", "perf_event_open", "mount", "pivot_root",
                 "process_madvise"):
        assert name in doc_worker.DENIED_SYSCALLS
    assert dict(doc_worker.PID_TARGETED_SYSCALLS) == {
        "prlimit64": 0, "sched_setaffinity": 0, "setpriority": 1,
        # CISO N3
        "sched_setscheduler": 0, "sched_setparam": 0, "sched_setattr": 0,
        "migrate_pages": 0, "move_pages": 0, "ioprio_set": 1}
    assert doc_worker.IOPRIO_WHO_PROCESS == 1


@linux_only
def test_seccomp_denies_kernel_surface_and_foreign_pid_targets():
    """A2: the new denials, and pid-targeted calls allowed only for 0/self."""
    res = _probe(
        "import ctypes, errno, json, os, pyseccomp as sc\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "def raw(name, *args):\n"
        "    ctypes.set_errno(0)\n"
        "    rc = libc.syscall(sc.resolve_syscall(sc.Arch.NATIVE, name), *args)\n"
        "    return 'ok' if rc != -1 else errno.errorcode[ctypes.get_errno()]\n"
        "out = {}\n"
        # Docker's default seccomp profile already refuses these two without
        # CAP_SYS_NICE; record what the HOST does before our filter loads.
        "out['pre_move_pages_self'] = raw('move_pages', 0, 0, None, None, None, 0)\n"
        "out['pre_migrate_pages_self'] = raw('migrate_pages', 0, 0, None, None)\n"
        "w.install_sandbox()\n"
        "for name in ('bpf', 'userfaultfd', 'setns', 'unshare', 'kcmp', 'keyctl',\n"
        "             'perf_event_open', 'mount', 'pivot_root', 'process_mrelease',\n"
        "             'process_madvise'):\n"
        "    nr = sc.resolve_syscall(sc.Arch.NATIVE, name)\n"
        "    ctypes.set_errno(0)\n"
        "    rc = libc.syscall(nr, -1, 0, 0, 0, 0)\n"
        "    out[name] = errno.errorcode.get(ctypes.get_errno(), 'ok') if rc == -1 else 'ok'\n"
        "old = (ctypes.c_uint64 * 2)()\n"
        "def prl(pid):\n"
        "    ctypes.set_errno(0)\n"
        "    return 'ok' if libc.prlimit(pid, 7, None, old) == 0 else "
        "errno.errorcode[ctypes.get_errno()]\n"
        "out['prlimit_0'] = prl(0); out['prlimit_me'] = prl(os.getpid())\n"
        "out['prlimit_parent'] = prl(os.getppid()); out['prlimit_1'] = prl(1)\n"
        "out['prlimit_sentinel'] = prl(w.SENTINEL_PID)\n"
        "import resource\n"
        "resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))\n"
        "out['setrlimit_self'] = 'ok'\n"
        "n = os.getpriority(os.PRIO_PROCESS, 0)\n"
        "os.setpriority(os.PRIO_PROCESS, 0, n); out['setpriority_self'] = 'ok'\n"
        "for key, fn in (('setpriority_parent', lambda: os.setpriority(os.PRIO_PROCESS, os.getppid(), n)),\n"
        "                ('setpriority_pgrp', lambda: os.setpriority(os.PRIO_PGRP, 0, n)),\n"
        "                ('setpriority_user', lambda: os.setpriority(os.PRIO_USER, 0, n)),\n"
        "                ('affinity_parent', lambda: os.sched_setaffinity(os.getppid(), {0})),\n"
        "                ('affinity_self', lambda: os.sched_setaffinity(0, os.sched_getaffinity(0)))):\n"
        "    try:\n        fn(); out[key] = 'ok'\n"
        "    except OSError as e:\n        out[key] = errno.errorcode[e.errno]\n"
        # CISO N3: raw syscalls (sched_setattr has no Python wrapper). Each is
        # tried on the sentinel pid (ESRCH without the filter) and on self.
        "attr = (ctypes.c_uint32 * 12)()\n"
        "attr[0] = 48  # sizeof(struct sched_attr); policy 0 (SCHED_OTHER), nice 0\n"
        "attr[4] = ctypes.c_uint32(n).value\n"
        "S = w.SENTINEL_PID\n"
        "ioprio = (2 << 13) | 4  # IOPRIO_CLASS_BE, level 4\n"
        "param = os.sched_param(0)\n"
        "for key, fn in (\n"
        "    ('setscheduler_sentinel', lambda: os.sched_setscheduler(S, os.SCHED_IDLE, param)),\n"
        "    ('setscheduler_parent', lambda: os.sched_setscheduler(os.getppid(), os.SCHED_IDLE, param)),\n"
        "    ('setscheduler_self', lambda: os.sched_setscheduler(0, os.SCHED_OTHER, param)),\n"
        "    ('setparam_sentinel', lambda: os.sched_setparam(S, param)),\n"
        "    ('setparam_self', lambda: os.sched_setparam(0, param))):\n"
        "    try:\n        fn(); out[key] = 'ok'\n"
        "    except OSError as e:\n        out[key] = errno.errorcode[e.errno]\n"
        "out['setattr_sentinel'] = raw('sched_setattr', S, attr, 0)\n"
        "out['setattr_self'] = raw('sched_setattr', 0, attr, 0)\n"
        "out['move_pages_sentinel'] = raw('move_pages', S, 0, None, None, None, 0)\n"
        "out['move_pages_self'] = raw('move_pages', 0, 0, None, None, None, 0)\n"
        "out['migrate_pages_sentinel'] = raw('migrate_pages', S, 0, None, None)\n"
        "out['migrate_pages_self'] = raw('migrate_pages', 0, 0, None, None)\n"
        "out['ioprio_sentinel'] = raw('ioprio_set', 1, S, ioprio)\n"
        "out['ioprio_self'] = raw('ioprio_set', 1, 0, ioprio)\n"
        "out['ioprio_me'] = raw('ioprio_set', 1, os.getpid(), ioprio)\n"
        "out['ioprio_pgrp'] = raw('ioprio_set', 2, 0, ioprio)\n"
        "out['ioprio_user'] = raw('ioprio_set', 3, os.getuid(), ioprio)\n"
        "print(json.dumps(out))\n")
    out = json.loads(res.stdout.decode().strip().splitlines()[-1])
    for key in ("setscheduler_sentinel", "setscheduler_parent", "setparam_sentinel",
                "setattr_sentinel", "move_pages_sentinel", "migrate_pages_sentinel",
                "ioprio_sentinel", "ioprio_pgrp", "ioprio_user"):
        assert out[key] == "EPERM", (key, out)
    for key in ("setscheduler_self", "setparam_self", "setattr_self", "ioprio_self",
                "ioprio_me"):
        assert out[key] == "ok", (key, out)
    # move_pages/migrate_pages on self: allowed by OUR filter, but a host
    # profile (Docker's default) may already refuse them. Only where the host
    # allows them is "self works" observable; test_n3_page_migration_rules_*
    # proves our rules structurally either way.
    if out["pre_move_pages_self"] != "EPERM":
        assert out["move_pages_self"] == "ok", out
    if out["pre_migrate_pages_self"] != "EPERM":
        assert out["migrate_pages_self"] != "EPERM", out
    for name in ("bpf", "userfaultfd", "setns", "unshare", "kcmp", "keyctl",
                 "perf_event_open", "mount", "pivot_root", "process_mrelease",
                 "process_madvise"):
        assert out[name] == "EPERM", (name, out)
    for key in ("prlimit_parent", "prlimit_1", "prlimit_sentinel", "setpriority_parent",
                "setpriority_pgrp", "setpriority_user", "affinity_parent"):
        assert out[key] == "EPERM", (key, out)
    for key in ("prlimit_0", "prlimit_me", "setrlimit_self", "setpriority_self",
                "affinity_self"):
        assert out[key] == "ok", (key, out)


@linux_only
def test_n3_pid_rules_are_the_proven_prlimit_rule():
    """CISO N3, independent of any host seccomp profile: every arg-0
    pid-targeted syscall's compiled filter block is IDENTICAL to prlimit64's
    (whose 0-or-self behaviour test_seccomp_denies_* proves by execution),
    and ioprio_set's pid cover on arg 1 equals setpriority's."""
    res = _probe(
        "import io, json, re, tempfile\n"
        "f = w.build_filter(31337)\n"
        "with tempfile.TemporaryFile('w+') as fh:\n"
        "    f.export_pfc(fh); fh.seek(0); text = fh.read()\n"
        "blocks = {}\n"
        "for part in re.split(r'\\n  # filter for syscall ', text)[1:]:\n"
        "    name = part.split('\"', 2)[1]\n"
        "    body = [l for l in part.splitlines()[1:] if not l.lstrip().startswith('if ($syscall')]\n"
        "    blocks[name] = '\\n'.join(body)\n"
        "print(json.dumps(blocks))\n")
    blocks = json.loads(res.stdout.decode().strip().splitlines()[-1])
    reference = blocks["prlimit64"]
    assert "action ERRNO(1)" in reference
    for name in ("sched_setscheduler", "sched_setparam", "sched_setattr",
                 "migrate_pages", "move_pages", "sched_setaffinity"):
        assert blocks[name] == reference, name

    def cover(block):  # the arg-1 pid cover, without the which-rule
        return [line for line in block.splitlines() if "$a1" in line or "ERRNO" in line]

    assert "$a0" in blocks["ioprio_set"]  # the which != IOPRIO_WHO_PROCESS rule
    assert cover(blocks["ioprio_set"])[-20:] == cover(blocks["setpriority"])[-20:]


# A real run_worker spawn under a parent hardened exactly like uvicorn. The
# parent carries a canary variable; the child tries to take it.
_HARDENED_PARENT = r"""
import asyncio, json, os, sys
app, mode, child = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, app)
import documents
if mode != "control":
    assert documents.make_process_non_dumpable()
def argv(kind, mem_mb, cpu_soft, max_output):
    return [sys.executable, "-I", "-c", child, mode, app]
res = asyncio.run(documents.run_worker("pdf", b"%PDF-", timeout=60, max_output=100000,
                                       mem_mb=512, argv_factory=argv))
print(json.dumps({"outcome": res.outcome.value, "parent": os.getpid(),
                  "child": json.loads(res.output or b"{}")}))
"""
_PARENT_PROBE_CHILD = r"""
import ctypes, errno, json, os, sys
mode, app = sys.argv[1], sys.argv[2]
sys.path.insert(0, app)
import doc_worker as w
w.apply_rlimits(512, 30)
if mode == "full":
    w.install_sandbox()
ppid = os.getppid()
out = {"ppid": ppid}
def attempt(fn):
    try:
        return fn()
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
def environ():
    data = open(f"/proc/{ppid}/environ", "rb").read()
    return "canary" if b"MFA_PARENT_CANARY=" in data else "no-canary"
def mem():
    open(f"/proc/{ppid}/mem", "rb").close()
    return "ok"
out["environ"] = attempt(environ)
out["mem"] = attempt(mem)
libc = ctypes.CDLL(None, use_errno=True)
old = (ctypes.c_uint64 * 2)()
ctypes.set_errno(0)
out["prlimit"] = "ok" if libc.prlimit(ppid, 7, None, old) == 0 else errno.errorcode[ctypes.get_errno()]
class iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
buf = ctypes.create_string_buffer(8)
local, remote = iovec(ctypes.cast(buf, ctypes.c_void_p), 8), iovec(0x10000, 8)
ctypes.set_errno(0)
rc = libc.process_vm_readv(ppid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
out["vm_readv"] = "ok" if rc >= 0 else errno.errorcode[ctypes.get_errno()]
print(json.dumps(out))
"""


def _hardened_parent_run(mode: str) -> dict:
    env = {**documents.worker_env(), "MFA_PARENT_CANARY": "1"}
    res = subprocess.run([sys.executable, "-I", "-c", _HARDENED_PARENT, str(APP), mode,
                          _PARENT_PROBE_CHILD],
                         capture_output=True, timeout=120, env=env)
    assert res.returncode == 0, res
    report = json.loads(res.stdout.decode().strip().splitlines()[-1])
    assert report["outcome"] == "ok", report
    assert report["child"]["ppid"] == report["parent"], report
    return report["child"]


@linux_only
@pytest.mark.skipif(sys.platform == "linux" and os.geteuid() == 0,
                    reason="root has CAP_SYS_PTRACE; the property is for the non-root mfa user")
def test_worker_cannot_read_or_limit_a_hardened_parent():
    """A2, spawned the real way (run_worker): a same-UID child can read a
    dumpable parent's environ (control, proving the probe works); a parent
    made non-dumpable as uvicorn is refuses environ and mem; with the worker's
    seccomp filter, prlimit and process_vm_readv on the parent are EPERM."""
    control = _hardened_parent_run("control")
    assert control["environ"] == "canary", control
    assert control["prlimit"] == "ok", control
    nondump = _hardened_parent_run("nondumpable")
    assert nondump["environ"] == "EACCES", nondump
    assert nondump["mem"] == "EACCES", nondump
    assert nondump["prlimit"] == "ok", nondump  # seccomp, not dumpability, stops this
    full = _hardened_parent_run("full")
    assert full["environ"] == "EACCES", full
    assert full["mem"] == "EACCES", full
    assert full["prlimit"] == "EPERM", full
    assert full["vm_readv"] == "EPERM", full


@linux_only
def test_app_parent_is_non_dumpable_after_startup(app_factory):
    import ctypes

    app_factory()
    libc = ctypes.CDLL(None, use_errno=True)
    assert libc.prctl(3, 0, 0, 0, 0) == 0  # PR_GET_DUMPABLE


@pytest.mark.skipif(sys.platform == "linux", reason="non-Linux path")
def test_make_non_dumpable_is_a_no_op_off_linux():
    assert documents.make_process_non_dumpable() is False


@linux_only
def test_selftest_audit_hook_check_needs_the_hook_itself():
    """G7: with seccomp on, the socket is refused even without the audit
    hook, so check (b) must insist on the hook's own message."""
    res = _probe("w.install_audit_hook = lambda: None\nraise SystemExit(w.selftest(['512']))\n")
    assert res.returncode == 1, res
    assert res.stdout.decode().strip().splitlines()[-1] == "SELFTEST FAIL b not_audit_hook"


def test_audit_hook_message_constant_matches_the_hook():
    res = _probe("w.install_audit_hook()\nimport socket\n"
                 "try:\n    socket.create_connection(('1.1.1.1', 53), timeout=1)\n"
                 "except PermissionError as e:\n    print(e)\n")
    assert res.stdout.decode().startswith(doc_worker.AUDIT_HOOK_MESSAGE), res


# ------------------------------------------------------------------ selftest


@linux_only
def test_selftest_passes():
    """The real `--selftest` (re-exec, main(), every check). Its verdict on
    check g follows THIS host's Yama setting: PASS with ptrace_scope=N when
    N >= 1, otherwise exactly `SELFTEST FAIL g ptrace_scope` — reached only
    after every other check has passed (g is last)."""
    res = subprocess.run([sys.executable, "-I", str(WORKER), "--selftest", "512"],
                         capture_output=True, timeout=120, env=documents.worker_env())
    lines = res.stdout.decode().strip().splitlines()
    scope = doc_worker.ptrace_scope()
    if scope is None or scope < 1:
        assert res.returncode == 1, res
        assert lines[-2:] == [f"ptrace_scope={'absent' if scope is None else scope}",
                              "SELFTEST FAIL g ptrace_scope"], lines
        return
    assert res.returncode == 0, res.stdout + res.stderr
    line = lines[-1]
    assert line.startswith("SELFTEST PASS VmData=")
    assert "seccomp=on" in line and "expat=expat_" in line
    assert line.endswith(f" ptrace_scope={scope}"), line
    # pytest is the parent: "blocked" once an app lifespan has hardened it in
    # this session, "dumpable-parent" before that. Never READABLE.
    assert line.split("parent_environ=")[1].split()[0] in ("blocked", "dumpable-parent"), line


# ------------------------------------------------- CISO N1: dumpability


def _host_ptrace_scope():
    return doc_worker.ptrace_scope()


@linux_only
def test_worker_is_non_dumpable_before_any_converter_import():
    """N1(a): the real main() path. A meta-path hook records the worker's
    dumpable flag at the FIRST markitdown import attempt: it must already
    be 0, and oom_score_adj (written before the prctl) must be 1000."""
    res = _probe(
        "import ctypes, importlib.abc\n"
        "seen = []\n"
        "class Spy(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, name, path, target=None):\n"
        "        if name == 'markitdown' and not seen:\n"
        "            seen.append(w.is_dumpable())\n"
        "            seen.append(open('/proc/self/oom_score_adj').read().strip())\n"
        "        return None\n"
        "sys.meta_path.insert(0, Spy())\n"
        "sys.argv = ['doc_worker.py', 'pdf', '512', '25', '2000000']\n"
        "rc = w.main()\n"
        "import os\n"
        "os.write(w._status_fd, ('SEEN %r RC %d' % (seen, rc)).encode())\n",
        stdin=doc_fixture("minimal.pdf"))
    assert b"SEEN [False, '1000'] RC 0" in res.stderr, res


@linux_only
def test_worker_step0_failure_exits_13():
    """A refused prctl is fail-closed (exit 13), after argv validation."""
    res = _probe(
        "w.make_non_dumpable = lambda: (_ for _ in ()).throw(OSError(1, 'refused'))\n"
        "sys.argv = ['doc_worker.py', 'pdf', '512', '25', '2000000']\n"
        "raise SystemExit(w.main())\n", stdin=doc_fixture("minimal.pdf"))
    assert res.returncode == documents.EXIT_SANDBOX, res
    assert res.stdout == b""


def test_ptrace_scope_parsing(tmp_path, monkeypatch):
    f = tmp_path / "ptrace_scope"
    for text, expected in (("1\n", 1), ("0", 0), ("3", 3), ("junk", None)):
        f.write_text(text)
        monkeypatch.setattr(doc_worker, "PTRACE_SCOPE_PATH", str(f))
        assert doc_worker.ptrace_scope() == expected
    monkeypatch.setattr(doc_worker, "PTRACE_SCOPE_PATH", str(tmp_path / "absent"))
    assert doc_worker.ptrace_scope() is None


def _selftest_with_scope(tmp_path, value: str | None):
    """The selftest exactly as main() runs it (non-dumpable first), with the
    Yama file replaced so both verdicts are provable on any Linux host."""
    path = tmp_path / "scope"
    if value is not None:
        path.write_text(value)
    return _probe(f"w.PTRACE_SCOPE_PATH = {str(path)!r}\nw.make_non_dumpable()\n"
                  "raise SystemExit(w.selftest(['512']))\n")


@linux_only
@pytest.mark.parametrize("value,shown", [("0", "0"), (None, "absent")])
def test_selftest_fails_g_when_ptrace_scope_below_1(tmp_path, value, shown):
    """N1(b): explicit failure, after every other check passed."""
    res = _selftest_with_scope(tmp_path, value)
    lines = res.stdout.decode().strip().splitlines()
    assert res.returncode == 1, res
    assert lines[-2:] == [f"ptrace_scope={shown}", "SELFTEST FAIL g ptrace_scope"], lines


@linux_only
@pytest.mark.parametrize("value", ["1", "2", "3"])
def test_selftest_passes_g_when_ptrace_scope_at_least_1(tmp_path, value):
    res = _selftest_with_scope(tmp_path, value)
    line = res.stdout.decode().strip().splitlines()[-1]
    assert res.returncode == 0, res
    assert line.startswith("SELFTEST PASS ") and line.endswith(f" ptrace_scope={value}"), line


@linux_only
def test_selftest_fails_g_when_worker_dumpable(tmp_path):
    res = _probe("w.PTRACE_SCOPE_PATH = '/nonexistent'\n"
                 "raise SystemExit(w.selftest(['512']))\n")  # no make_non_dumpable()
    assert res.stdout.decode().strip().splitlines()[-1] == "SELFTEST FAIL g worker_dumpable"


_SIBLING_MEM_PROBE = (
    "import errno, os\n"
    "pid = int(sys.argv[1])\n"
    "w.apply_rlimits(512, 30)\n"
    "w.install_sandbox()\n"
    "try:\n"
    "    fd = os.open(f'/proc/{pid}/mem', os.O_RDWR)\n"
    "    os.close(fd); print('OPENED')\n"
    "except OSError as e:\n"
    "    print(errno.errorcode[e.errno])\n"
)


def _sandboxed_probe_against(pid: int) -> str:
    prelude = f"import sys; sys.path.insert(0, {str(APP)!r}); import doc_worker as w\n"
    res = subprocess.run([sys.executable, "-I", "-c", prelude + _SIBLING_MEM_PROBE, str(pid)],
                         capture_output=True, timeout=120, env=documents.worker_env())
    assert res.returncode == 0, res
    return res.stdout.decode().strip()


@linux_only
def test_sandboxed_child_cannot_open_a_sibling_workers_mem():
    """N1(c), sibling = a REAL conversion worker, held while waiting on stdin
    (imports done, filter loaded). It is non-dumpable from its first
    statement, so this holds whatever the host's ptrace_scope."""
    sibling = subprocess.Popen([sys.executable, "-I", str(WORKER), "pdf", "512", "25", "2000000"],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=documents.worker_env())
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:  # wait until it has hardened itself
            try:
                if os.stat(f"/proc/{sibling.pid}/environ").st_uid == 0:
                    break
            except FileNotFoundError:
                pytest.fail("sibling worker exited early")
            time.sleep(0.05)
        assert os.stat(f"/proc/{sibling.pid}/environ").st_uid == 0
        assert _sandboxed_probe_against(sibling.pid) in ("EACCES", "EPERM")
    finally:
        sibling.kill()
        sibling.communicate()


@linux_only
@pytest.mark.skipif(sys.platform == "linux" and (_host_ptrace_scope() or 0) < 1,
                    reason="host kernel.yama.ptrace_scope is 0 or Yama is absent: a dumpable "
                           "same-UID sibling (the Playwright node driver) is NOT protected "
                           "here — the selftest fails 'g ptrace_scope' on such a host")
def test_sandboxed_child_cannot_open_a_dumpable_siblings_mem():
    """N1(c), sibling = a dumpable same-UID process standing in for the
    Playwright node driver: only Yama (scope >= 1) protects it."""
    sibling = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        assert _sandboxed_probe_against(sibling.pid) in ("EACCES", "EPERM")
    finally:
        sibling.kill()
        sibling.wait()


def test_onnxruntime_telemetry_disabled_everywhere():
    """CISO N2: the child env (both copies) and the image env carry
    ORT_DISABLE_TELEMETRY=1 (measured to stop the blkid shell-out, the device
    ID file and the telemetry thread in onnxruntime 1.30.0)."""
    assert documents.worker_env()["ORT_DISABLE_TELEMETRY"] == "1"
    assert doc_worker.WORKER_ENV["ORT_DISABLE_TELEMETRY"] == "1"
    dockerfile = (REPO / "Dockerfile").read_text().splitlines()
    assert "ENV ORT_DISABLE_TELEMETRY=1" in dockerfile


@linux_only
def test_selftest_stderr_has_no_onnxruntime_telemetry():
    """CISO N2, in the real interpreter: importing every converter (which
    imports onnxruntime via magika) produces no telemetry noise — no device
    ID persistence attempt, no `blkid` shell-out."""
    res = subprocess.run([sys.executable, "-I", str(WORKER), "--selftest", "512"],
                         capture_output=True, timeout=120, env=documents.worker_env())
    err = res.stderr.decode(errors="replace")
    assert "Failed to persist telemetry device ID" not in err, err
    assert "blkid" not in err, err
    assert "telemetry" not in err.lower(), err


SPEC = REPO / "docs" / "markitdown-spec.md"
# Optional: a mirrored copy of the spec kept in a notes vault. Set
# MFA_SPEC_MIRROR to its path to check the mirror stays in sync.
SPEC_MIRROR = pathlib.Path(os.environ.get("MFA_SPEC_MIRROR", "/nonexistent/mfa-spec-mirror.md"))


def _section_14() -> str:
    text = SPEC.read_text()
    return text.split("## 14. Residual risk", 1)[1].split("\n## 15.", 1)[0]


def test_spec_residual_risk_covers_ciso_gate3():
    """CISO N4: §14 states N1-N3 — the sibling /proc/mem risk and its
    ptrace_scope dependency, the sibling environ read that remains, the
    onnxruntime telemetry client and its suppression, the sched/ioprio cover."""
    s14 = _section_14()
    for needle in ("/proc/<pid>/mem", "ptrace_scope >= 1", "SELFTEST FAIL g ptrace_scope",
                   "first statement of `main()`", "Playwright node driver",
                   "/proc/<pid>/environ", "Yama does not restrict",
                   "ORT_DISABLE_TELEMETRY=1", "events.data.microsoft.com", "blkid",
                   "sched_setscheduler", "sched_setparam", "sched_setattr",
                   "migrate_pages", "move_pages", "ioprio_set", "IOPRIO_WHO_PROCESS"):
        assert needle in s14, needle
    # Every test §14 cites exists.
    src = pathlib.Path(__file__).read_text()
    for name in ("test_sandboxed_child_cannot_open_a_sibling_workers_mem",
                 "test_sandboxed_child_cannot_open_a_dumpable_siblings_mem",
                 "test_selftest_stderr_has_no_onnxruntime_telemetry",
                 "test_worker_cannot_read_or_limit_a_hardened_parent",
                 "test_container_parent_env_carries_no_secret_shaped_vars"):
        assert name in s14 and f"def {name}(" in src, name


@pytest.mark.skipif(not SPEC_MIRROR.exists(), reason="MFA_SPEC_MIRROR not set or missing")
def test_spec_mirror_body_matches_spec():
    marker = "# MarkItDown Integration"
    mirror = SPEC_MIRROR.read_text()
    assert mirror.startswith("---\n") and "\nrepo_path:" in mirror.split(marker, 1)[0]
    assert mirror[mirror.index(marker):] == SPEC.read_text()[SPEC.read_text().index(marker):]


def test_selftest_reports_a_letter_on_failure_off_linux():
    """Off Linux RLIMIT_DATA is not enforced, so check (a) must FAIL loudly
    rather than pass vacuously."""
    if sys.platform == "linux":
        pytest.skip("authoritative PASS is asserted by test_selftest_passes")
    res = subprocess.run([sys.executable, "-I", str(WORKER), "--selftest", "256"],
                         capture_output=True, timeout=120, env=documents.worker_env())
    assert res.returncode == 1
    assert res.stdout.decode().startswith("SELFTEST FAIL ")


def test_selftest_reexecs_under_the_worker_env(monkeypatch):
    """`docker exec ... --selftest` inherits the container env, which lacks
    MALLOC_ARENA_MAX; without it onnxruntime cannot import under the 512 MB
    RLIMIT_DATA on Linux. The selftest must re-exec under WORKER_ENV first."""
    monkeypatch.setenv("MFA_PARENT_ONLY_VAR", "x")
    code = ("import json, os, sys\n"
            "def _fake_execve(path, argv, env):\n"
            "    print(json.dumps({'path': path, 'argv': argv, 'env': env}))\n"
            "    sys.stdout.flush(); os._exit(0)\n"
            "os.execve = _fake_execve\n"
            "sys.argv = ['doc_worker.py', '--selftest', '256']\n"
            "w.main()\n")
    prelude = f"import sys; sys.path.insert(0, {str(APP)!r}); import doc_worker as w\n"
    res = subprocess.run([sys.executable, "-I", "-c", prelude + code], capture_output=True,
                         timeout=60, check=True)
    call = json.loads(res.stdout)
    assert call["env"] == documents.worker_env()
    assert "MFA_PARENT_ONLY_VAR" not in call["env"]
    assert call["path"] == sys.executable
    assert call["argv"][1:] == ["-I", str(WORKER), "--selftest", "256", "--in-worker-env"]


def test_selftest_checks_expat_version():
    import pyexpat

    assert pyexpat.version_info[:2] >= (2, 6), pyexpat.EXPAT_VERSION
    assert os.path.isfile(WORKER)


# ------------------------------------------------- parent env (spec §14)

# Variable-name fragments that indicate credential material. The child runs
# as the same UID as the parent, so it can read /proc/<ppid>/environ despite
# its own scrubbed env (residual risk, spec §14): the parent must therefore
# hold nothing worth stealing.
# Matched as whole `_`-delimited segments, so MIN_CONTENT_TOKENS (an LLM
# token count) is not a credential while GITHUB_TOKEN or OPENAI_API_KEY is.
_SECRET_NAME = ("SECRET", "TOKEN", "PASSWORD", "PASSWD", "KEY", "APIKEY",
                "CREDENTIAL", "CREDENTIALS", "AUTH", "COOKIE", "SESSION", "DSN")


def _secret_shaped(name: str) -> bool:
    return any(f"_{frag}_" in f"_{name.upper()}_" for frag in _SECRET_NAME)


def test_secret_shaped_matcher():
    for name in ("GITHUB_TOKEN", "OPENAI_API_KEY", "DB_PASSWORD", "SENTRY_DSN",
                 "AWS_SECRET_ACCESS_KEY", "token"):
        assert _secret_shaped(name), name
    for name in ("MIN_CONTENT_TOKENS", "MAX_DOC_BYTES", "CACHE_MAX_BYTES", "PATH"):
        assert not _secret_shaped(name), name


def _compose_service_env() -> dict[str, str]:
    """The `environment:` mapping of the one service, parsed with the stdlib
    (PyYAML is not a declared dependency). Fails loudly if the layout it
    relies on changes."""
    lines = (REPO / "docker-compose.yml").read_text().splitlines()
    start = lines.index("    environment:") + 1
    env: dict[str, str] = {}
    for line in lines[start:]:
        if line.startswith("    ") and not line.startswith("      "):
            break  # next service-level key
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        name, sep, value = stripped.partition(":")
        assert sep and line.startswith("      "), line
        env[name.strip()] = value.strip()
    assert "DOC_CONVERSION" in env and "INJECTION_DETECTION" in env, env
    return env


def test_container_parent_env_carries_no_secret_shaped_vars():
    """Defence in depth for the same-UID /proc/<ppid>/environ read (spec §14):
    the committed compose file and Dockerfile give the parent no
    credential-shaped variable and no env_file."""
    compose = (REPO / "docker-compose.yml").read_text()
    assert "env_file" not in compose
    names = set(_compose_service_env())
    dockerfile = (REPO / "Dockerfile").read_text().splitlines()
    for line in dockerfile:
        if line.startswith(("ENV ", "ARG ")):
            names.add(line.split(None, 1)[1].split("=", 1)[0].strip())
    offending = sorted(n for n in names if _secret_shaped(n))
    assert offending == [], offending
