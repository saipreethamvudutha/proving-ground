"""Keep every process a tool starts in one container that always dies with the run.

Windows: a Job Object that kills its members when the last handle closes, so it
also works when the worker itself is killed. Linux: a small guard process, which is
this file, starts the tool, adopts its orphans and ends all of them when the worker dies.
"""
import ctypes
import os
import signal
import subprocess
import sys

import psutil

WINDOWS = os.name == "nt"

if WINDOWS:
    from ctypes import wintypes as w
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    k32.CreateJobObjectW.restype = w.HANDLE
    k32.CreateJobObjectW.argtypes = [w.LPVOID, w.LPCWSTR]
    k32.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD]
    k32.QueryInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD, w.LPVOID]
    k32.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    k32.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
    k32.CloseHandle.argtypes = [w.HANDLE]
    ntdll.NtResumeProcess.argtypes = [w.HANDLE]

    class Basic(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", w.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]

    class Extended(ctypes.Structure):
        _fields_ = [("Basic", Basic), ("Io", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcess", ctypes.c_size_t), ("PeakJob", ctypes.c_size_t)]

    class PidList(ctypes.Structure):
        _fields_ = [("Assigned", w.DWORD), ("Count", w.DWORD), ("Pids", ctypes.c_size_t * 1024)]


class Contained:
    def __init__(self, argv: list[str], **popen):
        self.job = None
        if WINDOWS:
            self.job = k32.CreateJobObjectW(None, None)
            info = Extended()
            info.Basic.LimitFlags = 0x2000  # kill on job close
            if not self.job or not k32.SetInformationJobObject(self.job, 9, ctypes.byref(info), ctypes.sizeof(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            # Start suspended, so no child can appear before the job applies.
            self.proc = subprocess.Popen(argv, creationflags=0x4, **popen)
            if not k32.AssignProcessToJobObject(self.job, int(self.proc._handle)):
                self.proc.kill()
                raise ctypes.WinError(ctypes.get_last_error())
            ntdll.NtResumeProcess(int(self.proc._handle))
        else:
            ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER
            self.proc = subprocess.Popen([sys.executable, "-I", __file__, str(os.getpid()), *argv], start_new_session=True, **popen)

    def pids(self) -> list[int]:
        if WINDOWS:
            if not self.job:
                return []
            found = PidList()
            k32.QueryInformationJobObject(self.job, 3, ctypes.byref(found), ctypes.sizeof(found), None)
            return list(found.Pids[:found.Count])
        return [p.pid for p in self.members()]

    def members(self) -> list[psutil.Process]:
        """Linux: everything the tool started. It began in a new session, and no process can ever enter an older one.
        So whatever shares the session of the worker is its own, for example a health check in the other thread."""
        found = []
        for p in psutil.Process().children(recursive=True):
            try:
                if os.getsid(p.pid) != os.getsid(0):
                    found.append(p)
            except OSError:  # it just ended
                pass
        return found

    def memory_mb(self) -> float:
        total = 0
        for pid in self.pids():
            try:
                total += psutil.Process(pid).memory_info().rss
            except psutil.Error:
                pass
        return total / 1048576

    def close(self) -> None:
        """Kill everything that is left. Safe to call twice."""
        if WINDOWS:
            if self.job:
                k32.TerminateJobObject(self.job, 1)
                k32.CloseHandle(self.job)
                self.job = None
        else:
            for _ in range(20):
                left = self.members()
                if not left:
                    break
                for p in left:
                    try:
                        p.kill()
                    except psutil.Error:
                        pass
                psutil.wait_procs(left, timeout=0.5)
        self.proc.wait(timeout=10)


def guard(worker: int, argv: list[str]) -> int:
    """Linux only. Runs as its own process between the worker and the tool."""
    def end(*_) -> None:
        for _ in range(50):
            left = psutil.Process().children(recursive=True)
            if not left:
                break
            for p in left:
                try:
                    p.kill()
                except psutil.Error:
                    pass
            psutil.wait_procs(left, timeout=0.2)
        os._exit(143)
    signal.signal(signal.SIGTERM, end)
    libc = ctypes.CDLL(None)
    libc.prctl(36, 1, 0, 0, 0)  # orphans of the tool come to this process
    libc.prctl(1, signal.SIGTERM, 0, 0, 0)  # PR_SET_PDEATHSIG: tell this process when the worker dies
    if os.getppid() != worker:  # it died before the line above
        return 143
    try:
        code = subprocess.Popen(argv).wait()
    except OSError as exc:
        print(f"could not start the tool: {exc}", flush=True)
        return 127
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(guard(int(sys.argv[1]), sys.argv[2:]))
