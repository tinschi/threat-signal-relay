# SPDX-License-Identifier: AGPL-3.0-only
"""Regular-file inputs and atomic handoff between isolated services."""
import os
from pathlib import Path
import stat
import tempfile


def regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise OSError("Expected a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not os.path.samestat(before, info):
            raise OSError("Input changed while opening")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def read_small(path, limit):
    with regular(path) as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("File exceeds size limit")
    return data


def write_snapshot(path, data):
    temp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    staged = Path(temp.name)
    try:
        with temp as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(staged, path)
    finally:
        staged.unlink(missing_ok=True)


def invalidate(path):
    """Retry on the next cycle even when the volume cannot accept a replacement."""
    try:
        write_snapshot(path, b'{}\n')
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            # Even a read-only volume cannot extend the embedded snapshot lifetime.
            return False
    return True
