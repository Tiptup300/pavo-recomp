"""Run a command with a hard memory cap (a Windows job object), so one runaway compile
can't take the whole PC's memory: gemstone's clang went from 50 MB to 4.8 GB in a few
seconds on one 300 KB piece (2026-12-02) and stalled the PC for minutes. At the cap
Windows refuses clang's allocations and clang exits with an error instead.

    run(cmd, cap_mb) -> (CompletedProcess, peak_mb)
    python tools/memcap.py CAP_MB command ...
"""
import ctypes
import subprocess
import sys
from ctypes import wintypes

CAP_MB = 2500

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class BASIC(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD)]


class IO(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("ReadOps", "WriteOps", "OtherOps", "ReadBytes",
                                                "WriteBytes", "OtherBytes")]


class EXTENDED(ctypes.Structure):
    _fields_ = [("Basic", BASIC), ("Io", IO), ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


EXTENDED_INFO = 9
LIMIT_JOB_MEMORY = 0x200
LIMIT_KILL_ON_CLOSE = 0x2000
k32.CreateJobObjectW.restype = wintypes.HANDLE
k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
k32.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                          ctypes.c_void_p]
k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
k32.CloseHandle.argtypes = [wintypes.HANDLE]


def run(cmd, cap_mb=CAP_MB, **kw):
    job = k32.CreateJobObjectW(None, None)
    if not job:
        raise OSError(ctypes.get_last_error(), "CreateJobObject")
    info = EXTENDED()
    info.Basic.LimitFlags = LIMIT_JOB_MEMORY | LIMIT_KILL_ON_CLOSE
    info.JobMemoryLimit = cap_mb << 20
    if not k32.SetInformationJobObject(job, EXTENDED_INFO, ctypes.byref(info), ctypes.sizeof(info)):
        raise OSError(ctypes.get_last_error(), "SetInformationJobObject")
    try:
        # The process joins the job a moment after it starts, long before a compile has
        # allocated much; any child it starts (a separate -cc1) is inside the job too.
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
        if not k32.AssignProcessToJobObject(job, int(p._handle)):
            p.kill()
            raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject")
        out, err = p.communicate()
        k32.QueryInformationJobObject(job, EXTENDED_INFO, ctypes.byref(info), ctypes.sizeof(info), None)
        peak = info.PeakJobMemoryUsed >> 20
        dec = lambda b: b.decode("utf-8", "replace")
        return subprocess.CompletedProcess(cmd, p.returncode, dec(out), dec(err)), peak
    finally:
        k32.CloseHandle(job)


if __name__ == "__main__":
    r, peak = run(sys.argv[2:], int(sys.argv[1]))
    sys.stdout.write(r.stdout)
    sys.stderr.write(r.stderr)
    print(f"memcap: exit {r.returncode}, peak {peak} MB (cap {sys.argv[1]} MB)", file=sys.stderr)
    sys.exit(r.returncode)
