"""Write-once local records on an NTFS volume. No overwrites or automatic cleanup of results."""
from contextlib import contextmanager
import hashlib
import json
import os
from uuid import uuid4

from detector.predict import check, digest


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def encode(value):
    return (json.dumps(value, indent=2, allow_nan=False) + "\n").encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def exclusive(path):
    with path.open("a+b") as stream:
        stream.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield  # Closing the file also releases the lock on interruption.


@contextmanager
def output(path, binary=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(uuid4().hex+".partial")
    options = {} if binary else dict(encoding="utf-8", newline="")
    try:
        with tmp.open("xb" if binary else "x", **options) as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        if path.exists():
            check(digest(tmp) == digest(path), "Existing output differs: " + path.name)
        elif os.name == "nt":
            tmp.rename(path)  # Windows rejects an existing destination.
        else:
            os.link(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def publish(path, data):
    with output(path, binary=True) as stream:
        stream.write(data)
