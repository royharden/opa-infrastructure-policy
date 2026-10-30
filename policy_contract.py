"""Local contract runner for one authored OPA policy.

The only accepted document is a JSON object with exactly kind, public, and
encrypted. kind must be the string service. public and encrypted must be JSON
booleans. Only private and encrypted is allow. The runner never accepts Rego,
URLs, bundles, or a shell command from the caller.
"""

import json
import os
import signal
import stat
import subprocess
import sys
import uuid
from pathlib import Path

BUILD_DIR = Path(__file__).absolute().parent
AUTHORED_POLICY = (
    "package portfolio\n"
    "\n"
    "default allow := false\n"
    "\n"
    "allow if {\n"
    '  input.kind == "service"\n'
    "  input.public == false\n"
    "  input.encrypted == true\n"
    "}\n"
)
_ENCRYPTED_RULE = "  input.encrypted == true\n"
BROKEN_POLICY = "package portfolio\nallow if {\n"
ALLOW = b'{"decision":"allow"}'
DENY = b'{"decision":"deny"}'
INVALID_INPUT = b'{"error":"INVALID_INPUT"}'
EVALUATION_ERROR = b'{"error":"EVALUATION_ERROR"}'
_MAX_BYTES = 1024
_QUERY = "data.portfolio.allow"
_REPARSE = 0x400


class _Fail(Exception):
    pass


class ProcessOutcome:
    def __init__(self, returncode, stdout, stderr):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _bad_constant(_name):
    raise ValueError("non-standard JSON constant")


def _object_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = item
    return value


def _invalid(document):
    if not isinstance(document, (bytes, bytearray)) or len(document) > _MAX_BYTES:
        return True
    try:
        text = bytes(document).decode("utf-8")
        parsed = json.loads(text, object_pairs_hook=_object_pairs, parse_constant=_bad_constant)
    except (UnicodeError, json.JSONDecodeError, ValueError):
        return True
    if type(parsed) is not dict or set(parsed) != {"kind", "public", "encrypted"}:
        return True
    kind = parsed["kind"]
    public = parsed["public"]
    encrypted = parsed["encrypted"]
    return (
        type(kind) is not str
        or kind != "service"
        or type(public) is not bool
        or type(encrypted) is not bool
    )


def _lstat(path):
    try:
        return path.lstat()
    except OSError:
        raise _Fail() from None


def _linked(info):
    attrs = getattr(info, "st_file_attributes", 0) or 0
    return stat.S_ISLNK(info.st_mode) or bool(attrs & _REPARSE)


def _walk(path, *, want):
    if not isinstance(path, Path) or not path.is_absolute():
        raise _Fail()
    if any(part in ("", ".", "..") for part in path.parts[1:]):
        raise _Fail()
    current = Path(path.anchor)
    info = None
    for part in path.parts[1:]:
        current = current / part
        info = _lstat(current)
        if _linked(info):
            raise _Fail()
    if info is None or not want(info.st_mode):
        raise _Fail()
    return current


def _under_build(path, *, want):
    build = _walk(BUILD_DIR, want=stat.S_ISDIR)
    chosen = _walk(path, want=want)
    if chosen.parts[: len(build.parts)] != build.parts:
        raise _Fail()
    return chosen


def _write_new(path, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _purge(path):
    try:
        info = path.lstat()
    except OSError:
        return
    if _linked(info) or not stat.S_ISDIR(info.st_mode):
        os.unlink(path)
        return
    for child in path.iterdir():
        _purge(child)
    os.rmdir(path)


def _kill(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        proc.kill()
    try:
        proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        return


def default_process(argv, *, cwd, env, timeout_s):
    if not isinstance(argv, (list, tuple)) or not all(isinstance(item, str) for item in argv):
        raise _Fail()
    proc = subprocess.Popen(
        list(argv),
        shell=False,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill(proc)
        return ProcessOutcome(None, b"", b"")
    return ProcessOutcome(proc.returncode, stdout, stderr)


def _decision(stdout):
    if not isinstance(stdout, (bytes, bytearray)):
        raise _Fail()
    if bytes(stdout).strip() == b"true":
        return ALLOW
    if bytes(stdout).strip() == b"false":
        return DENY
    raise _Fail()


def _child_env(work):
    home = work / "home"
    tmp = work / "tmp"
    cache = work / "cache"
    config = work / "config"
    for directory in (home, tmp, cache, config):
        os.mkdir(directory, 0o700)
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "TEMP": str(tmp),
        "TMP": str(tmp),
        "XDG_CACHE_HOME": str(cache),
        "XDG_CONFIG_HOME": str(config),
        "LANG": "C",
        "LC_ALL": "C",
    }


def _run(document, policy_text, opa_path, temp_root, process, timeout_s):
    root = _under_build(temp_root, want=stat.S_ISDIR)
    # The checked asset may live on a slow host mount. Execute only a regular
    # file the caller already verified; never a symlink or a shell string.
    opa = _walk(Path(opa_path), want=stat.S_ISREG)
    work = root / ("eval-" + uuid.uuid4().hex)
    os.mkdir(work, 0o700)
    try:
        policy_path = work / "policy.rego"
        input_path = work / "input.json"
        _write_new(policy_path, policy_text.encode("utf-8"))
        _write_new(input_path, bytes(document))
        argv = [
            str(opa),
            "eval",
            "--format",
            "raw",
            "--data",
            str(policy_path),
            "--input",
            str(input_path),
            _QUERY,
        ]
        outcome = process(argv, cwd=str(work), env=_child_env(work), timeout_s=timeout_s)
        if outcome.returncode != 0:
            raise _Fail()
        return _decision(outcome.stdout)
    finally:
        _purge(work)


def _evaluate(document, *, policy_text, opa_path, temp_root, process, timeout_s):
    if _invalid(document):
        return INVALID_INPUT
    if process is None:
        process = default_process
    try:
        return _run(document, policy_text, Path(opa_path), Path(temp_root), process, timeout_s)
    except AssertionError:
        raise
    except Exception:
        return EVALUATION_ERROR


def evaluate(document, *, opa_path, temp_root, process=None, timeout_s=20.0):
    return _evaluate(
        document,
        policy_text=AUTHORED_POLICY,
        opa_path=opa_path,
        temp_root=temp_root,
        process=process,
        timeout_s=timeout_s,
    )


def evaluate_mutant(document, *, opa_path, temp_root, process=None, timeout_s=20.0):
    """Authored negative control: the same policy with the encrypted rule removed."""
    if AUTHORED_POLICY.count(_ENCRYPTED_RULE) != 1:
        return EVALUATION_ERROR
    return _evaluate(
        document,
        policy_text=AUTHORED_POLICY.replace(_ENCRYPTED_RULE, "", 1),
        opa_path=opa_path,
        temp_root=temp_root,
        process=process,
        timeout_s=timeout_s,
    )


def evaluate_broken(document, *, opa_path, temp_root, process=None, timeout_s=20.0):
    """Authored negative control: a module that cannot be evaluated."""
    return _evaluate(
        document,
        policy_text=BROKEN_POLICY,
        opa_path=opa_path,
        temp_root=temp_root,
        process=process,
        timeout_s=timeout_s,
    )


def main(argv):
    if argv:
        return 2
    document = sys.stdin.buffer.read(_MAX_BYTES + 1)
    if len(document) > _MAX_BYTES:
        sys.stdout.buffer.write(INVALID_INPUT)
        return 0
    try:
        result = evaluate(
            document,
            opa_path=Path(os.environ["OPA_BIN"]),
            temp_root=Path(os.environ["POLICY_TEMP_ROOT"]),
        )
    except KeyError:
        result = EVALUATION_ERROR
    sys.stdout.buffer.write(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
