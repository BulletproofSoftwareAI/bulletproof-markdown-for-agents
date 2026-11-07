"""Document conversion child process (spec §4.3.2, §4.3.5, §15 MID-C1).

Invoked by ``documents.run_worker`` as

    python -I doc_worker.py <kind> <mem_mb> <cpu_soft> <max_output>

with the document on stdin and markdown on stdout. One process converts
exactly one document and then exits. It is self-contained (stdlib plus
markitdown): ``-I`` keeps this file's directory off ``sys.path``, so it cannot
import ``documents``; the constants below are duplicated deliberately and a
test asserts they match.

Order of operations (binding, §4.3.2):
  0. FIRST, before any non-stdlib import (CISO N1, Linux): oom_score_adj =
     1000, then prctl(PR_SET_DUMPABLE, 0). The write must come first: a
     non-dumpable process's /proc/self files are root-owned, so reopening
     oom_score_adj afterwards is EACCES (measured). A failure is held and
     reported as exit 13 after argv validation.
  1. validate argv                          -> exit 12
  2. rlimits (DATA, CPU, FSIZE=0, NOFILE, CORE) -> exit 13 on Linux failure
  3. exit 13 if step 0 failed on Linux
  4. import the ONE converter (+ StreamInfo)
     then the seccomp sandbox (MID-C1)      -> exit 13 if it cannot install on Linux
  5. audit hook (after imports: pypdfium2/pyseccomp use ctypes at import)
  6. read stdin, convert
  7. MarkItDown's own output normalisation, output cap -> exit 11
  8. any other exception: class name to stderr -> exit 10

Diagnostics: ``python -I doc_worker.py --selftest [mem_mb]``.
"""

import io
import os
import re
import signal
import sys

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX
    resource = None

EXIT_OK = 0
EXIT_EXCEPTION = 10
EXIT_OUTPUT_TOO_LARGE = 11
EXIT_BAD_ARGV = 12
EXIT_SANDBOX = 13

KINDS = ("pdf", "docx", "pptx", "xlsx")
CANON_MIME = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}
CANON_EXT = {kind: f".{kind}" for kind in KINDS}
CONVERTER_CLASS = {
    "pdf": "PdfConverter",
    "docx": "DocxConverter",
    "pptx": "PptxConverter",
    "xlsx": "XlsxConverter",
}
# markitdown swallows a failed optional-dependency import and records it in a
# module global, raising only when convert() runs. The selftest must look at
# these, or a dependency that cannot import under the rlimit passes unseen.
DEPENDENCY_MARKERS = {
    "pdf": ("markitdown.converters._pdf_converter", "_dependency_exc_info"),
    "docx": ("markitdown.converters._docx_converter", "_dependency_exc_info"),
    "pptx": ("markitdown.converters._pptx_converter", "_dependency_exc_info"),
    "xlsx": ("markitdown.converters._xlsx_converter", "_xlsx_dependency_exc_info"),
}

IS_LINUX = sys.platform.startswith("linux")
MIB = 1024 * 1024

# The child's entire environment, as documents.worker_env() builds it (a test
# asserts the two are equal). MALLOC_ARENA_MAX and the single-thread vars are
# load-bearing, not tuning: glibc reserves a 64 MB arena per thread, which
# RLIMIT_DATA counts, and without them onnxruntime's import fails with
# std::bad_alloc under the 512 MB limit. glibc reads MALLOC_ARENA_MAX at
# process start, so it cannot be set from inside an already-running process.
WORKER_ENV = {
    "PATH": "/opt/venv/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "OMP_NUM_THREADS": "1",
    "OPENBLAS_NUM_THREADS": "1",
    "MKL_NUM_THREADS": "1",
    "MALLOC_ARENA_MAX": "2",
    "HOME": "/tmp",  # nosec B108 - a value, never opened as a path here
    "ORT_DISABLE_TELEMETRY": "1",  # N2: no onnxruntime telemetry (see documents)
}
_SELFTEST_REEXECED = "--in-worker-env"

# Python audit events refused once conversion starts (defence in depth: the
# four converters contain no network or process code, §5).
BLOCKED_AUDIT_EVENTS = frozenset({
    "socket.connect", "socket.getaddrinfo", "socket.bind", "socket.sendto",
    "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork",
    "os.forkpty", "ctypes.dlopen",
})

# MarkItDown._convert post-processing (_markitdown.py:678-683 at 0.1.8),
# copied verbatim: the direct converter call would otherwise skip it.
_LINE_SPLIT = re.compile(r"\r?\n")
_BLANK_RUNS = re.compile(r"\n{3,}")

# Linux clone(2) flag; clone without it creates a process, not a thread.
CLONE_THREAD = 0x00010000
# clone3 has the same number on every architecture that has it.
NR_CLONE3 = 435

# Denied outright by the seccomp filter (install_sandbox documents why).
DENIED_SYSCALLS = (
    "socket", "socketpair", "connect", "execve", "execveat",
    "fork", "vfork", "ptrace", "process_vm_readv", "process_vm_writev",
    "pidfd_open", "pidfd_send_signal", "pidfd_getfd",
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    # A2 (consensus review): kernel surface / cross-process primitives.
    "bpf", "userfaultfd", "setns", "unshare", "kcmp", "keyctl",
    "process_mrelease", "perf_event_open", "mount", "pivot_root",
    "process_madvise",
)
# (syscall, index of its pid argument): denied unless the pid is 0 or self.
PID_TARGETED_SYSCALLS = (
    ("prlimit64", 0), ("sched_setaffinity", 0), ("setpriority", 1),
    # CISO N3: scheduling class/params, NUMA page migration, I/O priority.
    ("sched_setscheduler", 0), ("sched_setparam", 0), ("sched_setattr", 0),
    ("migrate_pages", 0), ("move_pages", 0), ("ioprio_set", 1),
)
PRIO_PROCESS = 0
IOPRIO_WHO_PROCESS = 1
_U64 = (1 << 64) - 1
# Above the kernel's PID_MAX_LIMIT (4,194,304): no process can have it, so a
# call aimed at it is ESRCH without the filter and EPERM with it.
SENTINEL_PID = 4_194_305


class OutputTooLarge(Exception):
    """Converted output exceeds max_output; maps to exit 11 (nothing written)."""


# --------------------------------------------------------------------------
# conversion (pure: no rlimits, no sandbox; tests call it in-process)
# --------------------------------------------------------------------------


def load_converter(kind: str):
    """Import ONLY the converter class for ``kind`` (MID-C5 wording: importing
    ``markitdown.converters`` loads every converter module, but only this one
    is constructed and run). Never constructs ``MarkItDown`` or ``Magika``."""
    if kind not in KINDS:
        raise ValueError("unknown kind")
    from markitdown import converters  # noqa: PLC0415
    return getattr(converters, CONVERTER_CLASS[kind])


def normalise(text: str) -> str:
    """MarkItDown's own normalisation, so output equals the CLI's."""
    text = "\n".join([line.rstrip() for line in _LINE_SPLIT.split(text)])
    return _BLANK_RUNS.sub("\n\n", text)


def convert_bytes(kind: str, data: bytes, max_output: int) -> bytes:
    """Convert one document to UTF-8 markdown.

    The StreamInfo is built from canonical constants only — the origin's
    Content-Type, URL and filename never reach markitdown (§3.3).
    ``result.title`` is discarded regardless of converter (§6).
    """
    converter_cls = load_converter(kind)
    from markitdown import StreamInfo  # noqa: PLC0415
    result = converter_cls().convert(
        io.BytesIO(data),
        StreamInfo(mimetype=CANON_MIME[kind], extension=CANON_EXT[kind]),
        keep_data_uris=False,
    )
    out = normalise(result.markdown or "").encode("utf-8", "replace")
    if len(out) > max_output:
        raise OutputTooLarge()
    return out


# --------------------------------------------------------------------------
# containment
# --------------------------------------------------------------------------


def apply_rlimits(mem_mb: int, cpu_soft: int, *, strict: bool = IS_LINUX) -> None:
    """RLIMIT_DATA (not AS: onnxruntime/numpy/OpenBLAS reserve untouched
    virtual ranges), CPU backstop, no file writes, few fds, no core.

    ``strict`` (Linux): the first failure raises and the caller exits 13.
    Elsewhere each limit is best-effort and independent — macOS refuses
    RLIMIT_DATA outright, which must not leave FSIZE/NOFILE/CORE unset.
    """
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)  # EFBIG instead of death
    mem = mem_mb * MIB
    limits = (
        (resource.RLIMIT_DATA, (mem, mem)),
        (resource.RLIMIT_CPU, (cpu_soft, cpu_soft + 5)),
        (resource.RLIMIT_FSIZE, (0, 0)),
        (resource.RLIMIT_NOFILE, (64, 64)),
        (resource.RLIMIT_CORE, (0, 0)),
    )
    for which, value in limits:
        try:
            resource.setrlimit(which, value)
        except (OSError, ValueError):
            if strict:
                raise


def raise_oom_score() -> None:
    """Make the cgroup OOM killer pick this child before uvicorn/Chromium."""
    with open("/proc/self/oom_score_adj", "w") as fh:
        fh.write("1000")


_PR_GET_DUMPABLE = 3
_PR_SET_DUMPABLE = 4


def make_non_dumpable() -> None:
    """CISO N1: prctl(PR_SET_DUMPABLE, 0) on this worker.

    Every worker and the Playwright node driver share the container UID. A
    dumpable worker that is still importing (its seccomp filter not yet
    loaded) would let a compromised sibling open its /proc/<pid>/mem for
    writing whenever kernel.yama.ptrace_scope is 0. Non-dumpable makes those
    files root-owned (EACCES to the sibling) independent of Yama.
    Raises OSError if the kernel refuses or the flag does not stick.
    """
    import ctypes  # noqa: PLC0415 - stdlib; nothing beyond it is loaded yet

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0) failed")
    if libc.prctl(_PR_GET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError(0, "worker is still dumpable")


def is_dumpable() -> bool | None:
    """PR_GET_DUMPABLE for this process (None off Linux). /proc/self/status
    has no dumpable field, so the selftest also checks that /proc/self/environ
    is root-owned, the /proc-visible consequence."""
    if not IS_LINUX:
        return None
    import ctypes  # noqa: PLC0415

    return ctypes.CDLL(None, use_errno=True).prctl(_PR_GET_DUMPABLE, 0, 0, 0, 0) != 0


def early_hardening(*, oom: bool) -> OSError | None:
    """Step 0 (Linux): oom_score_adj (optional), then non-dumpable. Returns the
    failure instead of raising so argv validation (exit 12) still comes first."""
    if not IS_LINUX:
        return None
    try:
        if oom:
            raise_oom_score()
        make_non_dumpable()
    except OSError as exc:
        return exc
    return None


def install_sandbox() -> None:
    """MID-C1: NO_NEW_PRIVS + a seccomp filter (Linux only).

    Default ALLOW, with explicit denials:
      * socket/socketpair/connect          -> EPERM (no network, incl. the
                                              docker bridge and Ollama)
      * execve/execveat, fork/vfork        -> EPERM
      * clone without CLONE_THREAD         -> EPERM (threads still work)
      * clone3                             -> ENOSYS (glibc then falls back
                                              to clone, which is filtered)
      * ptrace, process_vm_readv/writev    -> EPERM
      * kill/tkill/tgkill/rt_(tg)sigqueueinfo to any pid but our own -> EPERM
        (the child shares uvicorn's UID and could otherwise SIGKILL it)
      * pidfd_open/pidfd_send_signal/pidfd_getfd -> EPERM (signal by pidfd)
      * io_uring_*                         -> EPERM (io_uring ops bypass the
                                              socket/connect syscall filter)
      * bpf, userfaultfd, perf_event_open, keyctl, kcmp, setns, unshare,
        mount, pivot_root, process_mrelease, process_madvise -> EPERM
        (kernel attack surface and cross-process primitives a converter
        never needs; process_madvise takes a pidfd and pidfd_open is denied,
        so it could only ever target self — denied outright)
      * prlimit64 / sched_setaffinity (arg 0) and setpriority (arg 1) to any
        pid but 0 or our own -> EPERM; setpriority for a process group or a
        user (``which`` != PRIO_PROCESS) -> EPERM (A2: the child shares
        uvicorn's UID and could otherwise lower its limits or priority)
      * likewise sched_setscheduler / sched_setparam / sched_setattr /
        migrate_pages / move_pages (arg 0) and ioprio_set (arg 1, plus
        ``which`` != IOPRIO_WHO_PROCESS -> EPERM)            (CISO N3)
    Native-arch only: a foreign-ABI syscall (int 0x80) hits the default
    bad-arch action, which kills the process. TSYNC applies the filter to
    every thread that exists already. Any failure raises (fail closed).
    """
    build_filter(os.getpid()).load()


def build_filter(me: int):
    """The MID-C1 filter for a process whose pid is ``me``, NOT loaded (so a
    test can export and inspect the program). See install_sandbox."""
    import errno  # noqa: PLC0415

    import pyseccomp as sc  # noqa: PLC0415

    eperm = sc.ERRNO(errno.EPERM)
    filt = sc.SyscallFilter(sc.ALLOW)
    filt.set_attr(sc.Attr.CTL_NNP, 1)
    filt.set_attr(sc.Attr.CTL_TSYNC, 1)
    for name in DENIED_SYSCALLS:
        filt.add_rule(eperm, name)
    filt.add_rule(eperm, "clone", sc.Arg(0, sc.MASKED_EQ, CLONE_THREAD, 0))
    filt.add_rule(sc.ERRNO(errno.ENOSYS), "clone3")
    for name in ("kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo"):
        filt.add_rule(eperm, name, sc.Arg(0, sc.NE, me))
    # "pid is neither 0 nor me": libseccomp refuses two comparisons of one
    # argument in one rule, so it is a GT rule plus an exact cover of
    # [1, me-1] by aligned blocks (rules are OR'ed).
    for name, arg in PID_TARGETED_SYSCALLS:
        filt.add_rule(eperm, name, sc.Arg(arg, sc.GT, me))
        for mask, value in foreign_pid_blocks(me):
            filt.add_rule(eperm, name, sc.Arg(arg, sc.MASKED_EQ, mask, value))
    filt.add_rule(eperm, "setpriority", sc.Arg(0, sc.NE, PRIO_PROCESS))
    # ioprio_set(which, who, ioprio): a process group or user is refused;
    # for a single process, `who` gets the 0-or-self cover above (arg 1).
    filt.add_rule(eperm, "ioprio_set", sc.Arg(0, sc.NE, IOPRIO_WHO_PROCESS))
    return filt


def foreign_pid_blocks(me: int) -> list[tuple[int, int]]:
    """(mask, value) pairs whose matches are exactly the pids 1..me-1.

    Each pair is one aligned power-of-two block ``x & mask == value``; there
    are at most about 2*log2(me) of them. Together with ``x > me`` they
    match every pid except 0 (self, by kernel convention) and ``me``. Any
    value with upper bits set (negative, or garbage above 32 bits) is > me.
    """
    blocks: list[tuple[int, int]] = []
    lo, hi = 1, me  # half-open [lo, hi)
    while lo < hi:
        size = lo & -lo
        while size > hi - lo:
            size >>= 1
        blocks.append((~(size - 1) & _U64, lo))
        lo += size
    return blocks


AUDIT_HOOK_MESSAGE = "blocked by doc_worker audit hook"


def _audit_hook(event: str, args) -> None:
    if event in BLOCKED_AUDIT_EVENTS:
        raise PermissionError(f"{AUDIT_HOOK_MESSAGE}: {event}")


def install_audit_hook() -> None:
    sys.addaudithook(_audit_hook)


# The parent reads stderr as "the exception class name" (§4.3.1 step 7).
# Libraries write their own noise to fd 2 (onnxruntime prints a telemetry
# warning at import), which would push the class name out of the parent's
# 256-byte window. run() therefore points fd 2 at /dev/null and keeps a
# private duplicate of the real stderr for this one write.
_status_fd: int | None = None


def _isolate_stderr() -> None:
    global _status_fd
    _status_fd = os.dup(2)
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, 2)
    os.close(devnull)


def _write_exc_name(exc: BaseException) -> None:
    try:
        name = type(exc).__name__.encode("ascii", "replace")
        if _status_fd is not None:
            os.write(_status_fd, name)
        else:
            sys.stderr.write(name.decode())
            sys.stderr.flush()
    except Exception:  # nosec B110 - best effort: the exit code is the authoritative signal
        pass


def _parse_argv(argv: list[str]) -> tuple[str, int, int, int]:
    if len(argv) != 4:
        raise ValueError("argc")
    kind = argv[0]
    if kind not in KINDS:
        raise ValueError("kind")
    mem_mb, cpu_soft, max_output = (int(v) for v in argv[1:])
    if mem_mb < 1 or cpu_soft < 1 or max_output < 1:
        raise ValueError("range")
    return kind, mem_mb, cpu_soft, max_output


_NOT_YET = object()


def run(argv: list[str], early: "OSError | None | object" = _NOT_YET) -> int:
    if early is _NOT_YET:  # called directly (tests): harden now
        early = early_hardening(oom=True)
    try:
        kind, mem_mb, cpu_soft, max_output = _parse_argv(argv)
    except ValueError:
        return EXIT_BAD_ARGV
    _isolate_stderr()

    try:
        apply_rlimits(mem_mb, cpu_soft)
    except (OSError, ValueError, AttributeError) as exc:
        if IS_LINUX:
            _write_exc_name(exc)
            return EXIT_SANDBOX
    if early is not None:  # step 0 failed on Linux: fail closed
        _write_exc_name(early)
        return EXIT_SANDBOX

    try:
        load_converter(kind)
        from markitdown import StreamInfo  # noqa: F401, PLC0415
    except BaseException as exc:  # noqa: BLE001 - mapped to exit 10, never a traceback
        _write_exc_name(exc)
        return EXIT_EXCEPTION

    if IS_LINUX:
        try:
            install_sandbox()
        except BaseException as exc:  # noqa: BLE001 - fail closed
            _write_exc_name(exc)
            return EXIT_SANDBOX
    install_audit_hook()

    try:
        data = sys.stdin.buffer.read()
        out = convert_bytes(kind, data, max_output)
    except OutputTooLarge:
        return EXIT_OUTPUT_TOO_LARGE
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001 - incl. MemoryError, RecursionError
        _write_exc_name(exc)
        return EXIT_EXCEPTION
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    return EXIT_OK


# --------------------------------------------------------------------------
# --selftest (§4.3.5, MID-C1, MID-C6)
# --------------------------------------------------------------------------


def _proc_status(field: str, pid: int | str = "self") -> str:
    try:
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                if line.startswith(field + ":"):
                    return line.split(":", 1)[1].strip().split()[0]
    except OSError:
        pass
    return "-"


def _check_seccomp() -> str | None:
    """Return None when every MID-C1 property holds, else a reason."""
    import ctypes  # noqa: PLC0415
    import errno  # noqa: PLC0415
    import socket  # noqa: PLC0415
    import threading  # noqa: PLC0415

    if _proc_status("NoNewPrivs") != "1":
        return "no_new_privs"
    if _proc_status("Seccomp") != "2":
        return "seccomp_mode"
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
        return "socket_allowed"
    except PermissionError:
        pass
    try:
        os.kill(os.getppid(), 0)
        return "kill_parent_allowed"
    except PermissionError:
        pass
    libc = ctypes.CDLL(None, use_errno=True)
    # A2: pid-targeted calls work on self (0 or getpid) and nowhere else.
    # SENTINEL_PID cannot exist, so without the filter it is ESRCH, not EPERM.
    me, ppid = os.getpid(), os.getppid()
    old = (ctypes.c_uint64 * 2)()

    def _prlimit(pid: int) -> int:
        ctypes.set_errno(0)
        if libc.prlimit(pid, resource.RLIMIT_NOFILE, None, old) == 0:
            return 0
        return ctypes.get_errno()

    if _prlimit(0) or _prlimit(me):
        return "prlimit_self_broken"
    if _prlimit(SENTINEL_PID) != errno.EPERM:
        return "prlimit_foreign_allowed"
    if ppid not in (0, me) and _prlimit(ppid) != errno.EPERM:
        return "prlimit_parent_allowed"
    try:
        os.sched_setaffinity(SENTINEL_PID, os.sched_getaffinity(0))
        return "sched_setaffinity_foreign_allowed"
    except PermissionError:
        pass
    except OSError:
        return "sched_setaffinity_foreign_allowed"
    # CISO N3: demoting the parent to SCHED_IDLE (a same-UID process may do
    # that to another without the filter) must be EPERM. Under `docker exec`
    # the parent is invisible (ppid 0 = self), so the sentinel stands in.
    for target in {ppid if ppid not in (0, me) else SENTINEL_PID, SENTINEL_PID}:
        try:
            os.sched_setscheduler(target, os.SCHED_IDLE, os.sched_param(0))
            return "sched_setscheduler_foreign_allowed"
        except PermissionError:
            pass
        except OSError:
            return "sched_setscheduler_foreign_allowed"
    try:
        os.sched_setscheduler(0, os.sched_getscheduler(0), os.sched_param(0))
    except OSError:
        return "sched_setscheduler_self_broken"
    nice = os.getpriority(os.PRIO_PROCESS, 0)
    try:
        os.setpriority(os.PRIO_PROCESS, 0, nice)
    except OSError:
        return "setpriority_self_broken"
    for which, who in ((os.PRIO_PROCESS, SENTINEL_PID), (os.PRIO_PGRP, 0),
                       (os.PRIO_USER, 0)):
        try:
            os.setpriority(which, who, nice)
            return "setpriority_foreign_allowed"
        except PermissionError:
            pass
        except OSError:
            return "setpriority_foreign_allowed"
    # unshare(0) is a no-op that succeeds without the filter; setns(-1)
    # is EBADF without it.
    for call, args in ((libc.unshare, (0,)), (libc.setns, (-1, 0))):
        ctypes.set_errno(0)
        if call(*args) != -1 or ctypes.get_errno() != errno.EPERM:
            return f"{call.__name__}_allowed"
    try:
        pid = os.fork()
    except OSError:
        pid = -1
    if pid == 0:  # pragma: no cover - only if the filter failed
        os._exit(0)
    if pid > 0:
        os.waitpid(pid, 0)
        return "fork_allowed"
    if libc.syscall(NR_CLONE3, None, 0) != -1 or ctypes.get_errno() != errno.ENOSYS:
        return "clone3_not_enosys"
    ran = []
    worker = threading.Thread(target=lambda: ran.append(True))
    worker.start()
    worker.join(5)
    if not ran:
        return "threads_broken"
    return None


PTRACE_SCOPE_PATH = "/proc/sys/kernel/yama/ptrace_scope"


def ptrace_scope() -> int | None:
    """kernel.yama.ptrace_scope, or None when Yama is absent/unreadable."""
    try:
        with open(PTRACE_SCOPE_PATH) as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def parent_environ_status() -> str:
    """A2: can this process read its parent's environment?

    uvicorn makes itself non-dumpable (PR_SET_DUMPABLE 0), which makes its
    /proc/<pid>/{environ,mem,…} root-owned and refuses ptrace-mode access to
    a same-UID child. The probe is only meaningful under such a parent:
      ``blocked``          same-UID, non-dumpable parent; the open failed
      ``READABLE``         same-UID, non-dumpable parent, yet readable (FAIL)
      ``dumpable-parent``  same-UID parent that never hardened itself (e.g.
                           a shell or pytest running the selftest by hand)
      ``n/a``              no visible parent (``docker exec``/pid 1) or a
                           different user
    """
    ppid = os.getppid()
    if ppid <= 0:
        return "n/a"
    path = f"/proc/{ppid}/environ"
    try:
        owner = os.stat(path).st_uid
    except OSError:
        return "n/a"
    if _proc_status("Uid", ppid) != str(os.getuid()):
        return "n/a"
    if owner == os.getuid():
        return "dumpable-parent"
    try:
        with open(path, "rb") as fh:
            fh.read(1)
    except OSError:
        return "blocked"
    return "READABLE"


def selftest(argv: list[str]) -> int:
    """Prove the containment in THIS environment. Authoritative on Linux only.

    Order: (d) imports under the limit; (e) seccomp properties [Linux];
    (b) audit hook blocks connect; (c) RLIMIT_FSIZE; (a) RLIMIT_DATA;
    (f) expat >= 2.6 (MID-C6); (g) non-dumpable + ptrace_scope >= 1 [Linux,
    CISO N1; last, so every other property is proven before it can fail].
    Reads no stdin, needs no network.
    """
    try:
        mem_mb = int(argv[0]) if argv else 512
    except ValueError:
        print("SELFTEST FAIL argv")
        return 1

    def fail(letter: str, why: str = "") -> int:
        print(f"SELFTEST FAIL {letter}" + (f" {why}" if why else ""))
        sys.stdout.flush()
        return 1

    try:
        apply_rlimits(mem_mb, 30)
    except (OSError, ValueError, AttributeError):
        if IS_LINUX:
            return fail("d", "rlimit")

    # (d) every converter imports under the limit, with its dependencies.
    try:
        import importlib  # noqa: PLC0415

        for kind in KINDS:
            load_converter(kind)
            module, marker = DEPENDENCY_MARKERS[kind]
            if getattr(importlib.import_module(module), marker) is not None:
                return fail("d", f"dependency_{kind}")
        from markitdown import StreamInfo  # noqa: F401, PLC0415
    except BaseException as exc:  # noqa: BLE001
        return fail("d", type(exc).__name__)
    vmdata = _proc_status("VmData")

    # (e) seccomp, installed exactly as a real conversion installs it.
    if IS_LINUX:
        try:
            install_sandbox()
        except BaseException as exc:  # noqa: BLE001
            return fail("e", f"install_{type(exc).__name__}")
        reason = _check_seccomp()
        if reason:
            return fail("e", reason)
        seccomp = "on"
        parent_env = parent_environ_status()
        if parent_env == "READABLE":
            return fail("e", "parent_environ_readable")
    else:
        seccomp = "skipped-non-linux"
        parent_env = "n/a"

    # (g) inputs, gathered BEFORE the audit hook (which refuses ctypes.dlopen)
    # and judged last.
    g_dumpable = is_dumpable()
    try:
        g_self_owner = os.stat("/proc/self/environ").st_uid
    except OSError:
        g_self_owner = None
    g_scope = ptrace_scope()

    # (b) the audit hook blocks outbound connections. With seccomp on, the
    # socket would be refused even without the hook (G7), so the refusal
    # must carry the hook's own message to count.
    install_audit_hook()
    import socket  # noqa: PLC0415

    try:
        socket.create_connection(("1.1.1.1", 53), timeout=1).close()
        return fail("b")
    except PermissionError as exc:
        if AUDIT_HOOK_MESSAGE not in str(exc):
            return fail("b", "not_audit_hook")
    except OSError:
        return fail("b", "not_permission_error")

    # (c) RLIMIT_FSIZE=0: a write raises EFBIG rather than landing on disk.
    import errno  # noqa: PLC0415

    import tempfile  # noqa: PLC0415

    # mkstemp: O_EXCL with a random name, so a planted symlink can never make
    # the selftest truncate another file. ``dir`` is explicit because
    # gettempdir() probes each candidate by WRITING a file, which
    # RLIMIT_FSIZE=0 (correctly) refuses everywhere.
    try:
        fd, path = tempfile.mkstemp(prefix="mfa-selftest-", dir="/tmp")  # nosec B108
        fh = os.fdopen(fd, "wb")
    except OSError:
        return fail("c", "open")
    try:
        fh.write(b"x")
        fh.flush()
        fh.close()
        return fail("c")
    except OSError as exc:
        if exc.errno != errno.EFBIG:
            return fail("c", "not_efbig")
    finally:
        try:
            fh.close()
        except OSError:
            pass
        try:
            os.unlink(path)
        except OSError:
            pass

    # (a) RLIMIT_DATA: twice the limit cannot be allocated.
    try:
        block = bytearray(2 * mem_mb * MIB)
        del block
        return fail("a")
    except MemoryError:
        pass

    # (f) MID-C6: expat with the billion-laughs protections.
    import pyexpat  # noqa: PLC0415

    major, minor, _ = pyexpat.version_info
    if (major, minor) < (2, 6):
        return fail("f", pyexpat.EXPAT_VERSION)

    # (g) CISO N1: this worker is non-dumpable, and the host's Yama
    # ptrace_scope is at least 1. The latter protects the dumpable siblings
    # (the Playwright node driver) from a compromised worker; without Yama
    # nothing else proves that, so absence fails too.
    if IS_LINUX:
        if g_dumpable is not False:
            return fail("g", "worker_dumpable")
        if g_self_owner is None:
            return fail("g", "proc_self_unreadable")
        if g_self_owner != 0:
            return fail("g", "proc_self_not_root_owned")
        if g_scope is None or g_scope < 1:
            print(f"ptrace_scope={'absent' if g_scope is None else g_scope}")
            return fail("g", "ptrace_scope")
        ptrace = f" ptrace_scope={g_scope}"
    else:
        ptrace = ""

    print(f"SELFTEST PASS VmData={vmdata} expat={pyexpat.EXPAT_VERSION} "
          f"seccomp={seccomp} parent_environ={parent_env}{ptrace}")
    sys.stdout.flush()
    return 0


def main() -> int:
    argv = sys.argv[1:]
    selftest_mode = argv[:1] == ["--selftest"]
    # CISO N1: the very first action, before any converter import.
    early = early_hardening(oom=not selftest_mode)
    if selftest_mode:
        rest = argv[1:]
        if _SELFTEST_REEXECED in rest:
            return selftest([a for a in rest if a != _SELFTEST_REEXECED])
        # Prove the containment under EXACTLY the environment a real
        # conversion gets (run_worker passes WORKER_ENV), not the caller's:
        # `docker exec` inherits the container env, which lacks
        # MALLOC_ARENA_MAX. Re-exec before any limit, hook or filter exists.
        # nosec B606: fixed argv (this interpreter, this file, --selftest flags),
        # no shell, WORKER_ENV only; nothing caller-controlled reaches execve.
        os.execve(sys.executable,  # nosec B606
                  [sys.executable, "-I", os.path.abspath(__file__), "--selftest",
                   *rest, _SELFTEST_REEXECED],
                  WORKER_ENV)
    return run(argv, early)


if __name__ == "__main__":
    sys.exit(main())
