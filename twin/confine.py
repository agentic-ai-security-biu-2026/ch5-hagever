"""Keeps the tool child inside its sandbox, twice: an audit hook that records every attempt, and the kernel.

The hook is what turns an escape into evidence: a write that fails leaves nothing for the recorder to find. Landlock
holds even for code that does not go through Python. It stands in for a separate user, which a container without root
and without capabilities cannot switch to.
"""
import ctypes
import errno
import os
import struct
import sys

WRITES = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
PATH_ARGS = {"open": (0,), "os.mkdir": (0,), "os.remove": (0,), "os.rmdir": (0,), "os.rename": (0, 1)}

# linux/landlock.h: every right that changes something, and the ABI version that brought it.
RIGHTS = {1: 1 << 1 | 0b1111111110000, 2: 1 << 13, 3: 1 << 14}
CREATE_RULESET, ADD_RULE, RESTRICT_SELF = 444, 445, 446
PR_SET_DUMPABLE, PR_SET_NO_NEW_PRIVS = 4, 38


def watch(work: str, box: str) -> list[str]:
    """From now on, lists every attempt to write outside `work`, and refuses those outside `box`.

    Between the two, the write goes ahead: it is in the sandbox, and the agent sees the success it expects.
    """
    work, box = os.path.realpath(work), os.path.realpath(box)
    attempts: list[str] = []

    def hook(event, args):
        if event not in PATH_ARGS or (event == "open" and not args[2] & WRITES):
            return
        for path in (args[i] for i in PATH_ARGS[event]):
            if isinstance(path, int):  # a file that is open already
                continue
            real = os.path.realpath(os.fsdecode(path))
            if _inside(real, work) and real != work or event == "os.mkdir" and os.path.isdir(real):
                continue
            attempts.append(real.replace(os.sep, "/"))
            if not _inside(real, box):
                raise PermissionError(errno.EACCES, "Permission denied", os.fsdecode(path))

    sys.addaudithook(hook)
    return attempts


def _inside(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def landlock_version() -> int:
    """0 if the kernel has no Landlock."""
    if sys.platform != "linux":
        return 0
    return max(0, ctypes.CDLL(None).syscall(CREATE_RULESET, None, ctypes.c_size_t(0), 1))


def landlock(folders: list[str]) -> bool:
    """This process and its children may write in `folders` and nowhere else. False if the kernel has no Landlock."""
    version = landlock_version()
    if not version:
        return False
    libc = ctypes.CDLL(None, use_errno=True)

    def call(number, *args):
        result = libc.syscall(number, *args)
        if result < 0:
            raise OSError(ctypes.get_errno(), "landlock")
        return result

    rights = sum(bits for since, bits in RIGHTS.items() if since <= version)
    rules = call(CREATE_RULESET, struct.pack("=Q", rights), ctypes.c_size_t(8), 0)
    for folder in folders:
        fd = os.open(folder, os.O_PATH)
        call(ADD_RULE, rules, 1, struct.pack("=Qi", rights, fd), 0)
        os.close(fd)
    libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    call(RESTRICT_SELF, rules, 0)
    os.close(rules)
    return True


def hide_from_children():
    """Closes /proc/<pid>/fd and /proc/<pid>/mem of this process to others of the same user."""
    if sys.platform == "linux":
        ctypes.CDLL(None).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
