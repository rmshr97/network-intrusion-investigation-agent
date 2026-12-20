"""Sample simultaneous process working sets on Windows. No energy inference."""
import ctypes as ct
from ctypes import wintypes as w
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

from local_llm import config as cfg
from local_llm.adapter import decode, encode

INTERVAL = .2


class Counters(ct.Structure):
    _fields_ = [("size",w.DWORD),("faults",w.DWORD)] + [(k,ct.c_size_t) for k in
        ("peak","working","peak_pool","pool","peak_nonpaged","nonpaged","pagefile","peak_pagefile")]


def process(pid,check_server=False):
    kernel = ct.WinDLL("kernel32")
    kernel.OpenProcess.restype = w.HANDLE
    handle = w.HANDLE(kernel.OpenProcess(0x0410,False,pid))
    if not handle:
        return None
    try:
        if check_server:
            path,n = ct.create_unicode_buffer(32768),w.DWORD(32768)
            if not kernel.QueryFullProcessImageNameW(handle,0,path,ct.byref(n)):
                return None
            file = Path(path.value).resolve()
            if file.name.lower()!="llama-server.exe" or not file.is_relative_to(cfg.HOME/cfg.BUILD):
                return None
        c = Counters()
        c.size = ct.sizeof(c)
        if ct.WinDLL("psapi").GetProcessMemoryInfo(handle,ct.byref(c),c.size):
            return c.working
    finally:
        kernel.CloseHandle(handle)
    return None


def server_pid():
    """Resolve only the pinned loopback listener, without probing other services."""
    api = ct.WinDLL("iphlpapi").GetExtendedTcpTable
    n = w.DWORD()
    api(None,ct.byref(n),False,socket.AF_INET,3,0)  # TCP_TABLE_OWNER_PID_LISTENER
    if n.value<4:
        return None
    buf = ct.create_string_buffer(n.value)
    if api(buf,ct.byref(n),False,socket.AF_INET,3,0):
        return None
    rows = (w.DWORD*(n.value//4)).from_buffer(buf)
    for i in range(rows[0]):
        _,addr,port,_,_,pid = rows[1+i*6:7+i*6]
        if (addr==int.from_bytes(socket.inet_aton(cfg.HOST),"little") and socket.ntohs(port & 65535)==cfg.PORT
                and process(pid,True) is not None):
            return pid
    return None


def environment():
    status = (ct.c_ubyte*12)()
    ac = status[0] if ct.WinDLL("kernel32").GetSystemPowerStatus(status) else 255
    scheme = ct.c_void_p()
    plan = None
    if not ct.WinDLL("powrprof").PowerGetActiveScheme(None,ct.byref(scheme)):
        from uuid import UUID
        plan = str(UUID(bytes_le=ct.string_at(scheme,16)))
        ct.WinDLL("kernel32").LocalFree(scheme)
    return dict(ac={0:"battery",1:"plugged in"}.get(ac,"unknown"),power_scheme=plan,
                server_pid=server_pid(),driver_pid=os.getpid())


def system_ticks():
    idle,kernel,user = (ct.c_ulonglong() for _ in range(3))
    if ct.WinDLL("kernel32").GetSystemTimes(ct.byref(idle),ct.byref(kernel),ct.byref(user)):
        return idle.value,kernel.value+user.value


class Monitor:
    def __init__(self,server,clock=time.perf_counter,reader=process):
        self.clock,self.reader,self.server = clock,reader,server
        self.rows,self.child = [],None
        self.done = threading.Event()
        self.lock = threading.Lock()

    def sample(self):
        with self.lock:
            child = self.child
            def read(pid):
                if pid is not None:
                    try:
                        return self.reader(pid)
                    except OSError:
                        return None
            driver,server,tool = read(os.getpid()),read(self.server),read(child)
            self.rows.append(dict(at=round(self.clock()-self.start,6),driver=driver,server=server,
                                  child_pid=child,tool=tool))

    def watch(self):
        while not self.done.wait(INTERVAL):
            self.sample()

    def begin(self):
        self.ticks = system_ticks()
        self.start = self.clock()
        self.sample()
        self.thread = threading.Thread(target=self.watch,daemon=True)
        self.thread.start()

    def finish(self):
        self.done.set()
        self.thread.join()
        self.sample()
        result = self.metrics(self.clock()-self.start)
        end = system_ticks()
        result["host_busy_fraction"] = None
        if self.ticks and end and end[1]>self.ticks[1]:
            result["host_busy_fraction"] = 1-(end[0]-self.ticks[0])/(end[1]-self.ticks[1])
        return result

    def metrics(self,elapsed):
        full = [r["driver"]+r["server"]+(r["tool"] or 0) for r in self.rows
                if r["driver"] is not None and r["server"] is not None
                and (r["child_pid"] is None or r["tool"] is not None)]
        def peak(key):
            return max((r[key] for r in self.rows if r[key] is not None),default=None)
        return dict(seconds=elapsed,peak_bytes=max(full,default=None),driver_peak=peak("driver"),
                    server_peak=peak("server"),tool_peak=peak("tool"),samples=len(self.rows),
                    incomplete_samples=len(self.rows)-len(full),energy_j=None)

    def tool(self,name,args,case,timeout):
        # Preserve the Stage 10 subprocess isolation while tracking the actual child PID.
        proc = subprocess.Popen([sys.executable,"-B","-m","evidence",name],cwd=cfg.ROOT,
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.child = proc.pid
        try:
            self.sample()
            raw,_ = proc.communicate(encode(dict(observation=case,arguments=args)).encode(),timeout=timeout)
        except BaseException:
            proc.kill()
            proc.communicate()
            raise
        finally:
            self.child = None
        if proc.returncode:
            raise RuntimeError("Tool failed")
        return decode(raw.decode("utf-8"))
