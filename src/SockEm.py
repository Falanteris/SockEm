# SockEm - Forensic Network Scanner
# Copyright (C) 2025 Falanteris
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
import argparse
import ctypes
import functools
import ipaddress
import json
import os
import platform
import signal
import socket
import struct
import subprocess
import sys
import time
import types
import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone


argp = argparse.ArgumentParser(
    description="use interactive or not?"
)

argp.add_argument("--interactive", action="store_true")

cli_args = argp.parse_args()

GLOBAL_IP_WHITELIST = set()

DAEMONIZE = True if os.getenv("DAEMONIZE") == "1" else False

# BEATEM_ONBD_HOST = os.getenv("BEATEM_ONBD_HOST")
# BEATEM_ONBD_PORT = os.getenv("BEATEM_ONBD_PORT")
# # BeatEm Credentials
# BEATEM_TOKEN = os.getenv("BEATEM_TOKEN")

# OpenSearch credentials

MAX_RETRIES = os.getenv("MAX_RETRIES") or 3

GLOBAL_TIMEOUT = os.getenv("GLOBAL_TIMEOUT") or 5

INTEGRATE_URL = os.getenv("INTEGRATE_URL")

NOTIFY_LEVEL = os.getenv("NOTIFY_LEVEL")

INTERACTIVE = os.getenv("INTERACTIVE")=="1" 
    
extracted_rid = []

ruleset = []

detected = []

config_data = {}

severity_chart = {
    "INFO":1,
    "MEDIUM":2,
    "HIGH":3,
    "CRITICAL":4
}
def ip_list(notation):
    agg_ip = set()
    notation = notation.split(",") 
    for items in notation:
        check_subnet = items.split("/")
        if len(check_subnet) == 2:
            # processing all subnets
            [agg_ip.add(str(addr)) for addr in ipaddress.ip_network(items).hosts()]
        else:
            agg_ip.update(notation)
    
    global GLOBAL_IP_WHITELIST

    GLOBAL_IP_WHITELIST.update(agg_ip)
    return agg_ip


def process_enhancement(data: dict):
    # PPID is collected together with the socket now (no per-match wmic/ps call).
    data.setdefault("PPID", None)
    return data

def get_outbound_ip():

    ip_addr = "127.0.0.1"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip_addr = s.getsockname()[0]
        s.close()    
    except socket.error:
        pass

    return ip_addr

def load_receivers():
    global config_data

    config_data = {
        "url":INTEGRATE_URL
    }
    
# ---------------------------------------------------------------------------
# Collectors
#
# Every platform hands run_scan() the same pair:
#   sockets - list of dicts: proto, state, src_ip, src_port, dst_ip, dst_port, pid, uid
#   procs   - {pid: process dict} for the pids that own a socket
#
# Ports and pids are strings (PQL compares them as strings). Only LISTEN and
# ESTABLISHED TCP sockets are reported. Linux and Windows read the OS tables
# directly and spawn no child processes; macOS has no /proc, so it runs two
# (lsof for sockets, one batched ps for process details).
# ---------------------------------------------------------------------------

_V4_MAPPED_PREFIX = b"\x00" * 10 + b"\xff\xff"


def _ip6_str(raw):
    """16 raw bytes -> text. IPv4-mapped addresses (dual-stack sockets) become plain IPv4."""
    if raw[:12] == _V4_MAPPED_PREFIX:
        return socket.inet_ntoa(raw[12:])
    return socket.inet_ntop(socket.AF_INET6, raw)


@functools.lru_cache(maxsize=4096)
def _is_local(ip):
    """True for loopback / unspecified addresses (127/8, ::1, 0.0.0.0, ::)."""
    try:
        addr = ipaddress.ip_address(str(ip).strip("[]"))
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return addr.is_loopback or addr.is_unspecified


def _proc_matches(beat, wanted):
    """PQL process-name match: the short name, the full exe path, or the exe's file name."""
    if wanted == "*":
        return True
    exe = beat.get("EXE") or ""
    candidates = [beat.get("PROCESSNAME") or "", exe,
                  exe.replace("\\", "/").rsplit("/", 1)[-1]]
    if sys.platform == "win32":
        wanted = wanted.lower()
        candidates = [c.lower() for c in candidates]
    return wanted in candidates


def _unknown_proc(sock):
    """Socket whose owner couldn't be resolved (needs root/Administrator)."""
    user = _linux_user(sock["uid"]) if "uid" in sock else None
    return {"USER": user, "ID": None, "PPID": None, "PROCESSNAME": None,
            "EXE": None, "Memory_Usage": None}


# ---- Linux: /proc ---------------------------------------------------------

_LINUX_TCP_STATE = {"01": "ESTABLISHED", "0A": "LISTEN"}


@functools.lru_cache(maxsize=4096)
def _linux_addr(hex_ip):
    """'0100007F' / 32-hex-char IPv6 from /proc/net/tcp* -> text.

    The kernel prints each 32-bit word in host byte order, so rebuilding the
    network-order bytes works on both little- and big-endian machines.
    """
    raw = b"".join(int(hex_ip[i:i + 8], 16).to_bytes(4, sys.byteorder)
                   for i in range(0, len(hex_ip), 8))
    return socket.inet_ntoa(raw) if len(raw) == 4 else _ip6_str(raw)


def _linux_read_tcp():
    sockets = []
    for path, proto in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")):
        try:
            fh = open(path)
        except OSError:
            continue  # e.g. IPv6 disabled
        with fh:
            next(fh, None)  # header
            for line in fh:
                p = line.split()
                state = _LINUX_TCP_STATE.get(p[3])
                if state is None:
                    continue  # skip TIME_WAIT and friends before decoding anything
                lip, lport = p[1].split(":")
                rip, rport = p[2].split(":")
                sockets.append({
                    "proto": proto, "state": state,
                    "src_ip": _linux_addr(lip), "src_port": str(int(lport, 16)),
                    "dst_ip": _linux_addr(rip), "dst_port": str(int(rport, 16)),
                    "uid": int(p[7]), "inode": p[9], "pid": None,
                })
    return sockets


def _linux_resolve_owners(sockets):
    """Fill in sock['pid'] by matching socket inodes against /proc/<pid>/fd.

    Pids are walked in ascending order (so a listener shared with forked workers
    is attributed to the parent) and the walk stops as soon as every inode is
    resolved. Without root only your own processes are visible; the rest stay
    pid=None and are still reported, with the uid taken from /proc/net/tcp.
    """
    pending = {}
    for s in sockets:
        if s["inode"] != "0":
            pending.setdefault(s["inode"], []).append(s)
    if not pending:
        return
    for pid in sorted((n for n in os.listdir("/proc") if n.isdigit()), key=int):
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:  # exited meanwhile, or not ours
            continue
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                for s in pending.pop(link[8:-1], ()):
                    s["pid"] = pid
        if not pending:
            return


@functools.lru_cache(maxsize=256)
def _linux_user(uid):
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return str(uid)


@functools.lru_cache(maxsize=1)
def _linux_consts():
    mem_kb = 0
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    mem_kb = int(line.split()[1])
                    break
    except OSError:
        pass
    return os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE") // 1024, mem_kb


def _linux_proc_info(pid, uptime):
    """Process details straight from /proc/<pid> (same fields `ps aux` used to give)."""
    hz, page_kb, mem_kb = _linux_consts()
    base = f"/proc/{pid}"
    try:
        with open(f"{base}/stat") as fh:
            raw = fh.read()
        uid = os.stat(base).st_uid
    except OSError:
        return None  # vanished between the socket read and now
    # comm sits in parentheses and may itself contain spaces or ')'
    rp = raw.rfind(")")
    comm = raw[raw.find("(") + 1:rp]
    f = raw[rp + 2:].split()  # f[0] is field 3 of proc(5)
    state, ppid, tty_nr = f[0], f[1], int(f[4])
    cpu_s = (int(f[11]) + int(f[12])) / hz
    elapsed = max(uptime - int(f[19]) / hz, 0.01)
    vsz_kb = int(f[20]) // 1024
    rss_kb = int(f[21]) * page_kb
    try:
        exe = os.readlink(f"{base}/exe")  # a trailing " (deleted)" is preserved
    except OSError:
        exe = None  # kernel thread, or not permitted
    tty = "?"
    if tty_nr:
        try:
            link = os.readlink(f"{base}/fd/0")
            tty = link[5:] if link.startswith("/dev/") else "?"
        except OSError:
            pass
    started = time.localtime(time.time() - elapsed)
    return {
        "USER": _linux_user(uid), "ID": pid, "PPID": ppid,
        "%CPU": f"{100 * cpu_s / elapsed:.1f}",
        "%MEM": f"{100 * rss_kb / mem_kb:.1f}" if mem_kb else "0.0",
        "VSZ": str(vsz_kb), "Memory_Usage": rss_kb, "TTY": tty, "STAT": state,
        "START": time.strftime("%H:%M" if elapsed < 86400 else "%b%d", started),
        "TIME": f"{int(cpu_s // 60)}:{int(cpu_s % 60):02d}",
        "PROCESSNAME": comm, "EXE": exe,"MD5_FILE_HASH":_calculate_hash(exe)
    }

def _calculate_hash(file_path: str):

    algorithm = "md5"

    hash_func = hashlib.new(algorithm)
    try:
        with open(file_path, 'rb') as file:
            # Read the file in chunks of 8192 bytes
            while chunk := file.read(8192):
                hash_func.update(chunk)
        
        return hash_func.hexdigest()
    except:
        return None
    
def _collect_linux():
    sockets = _linux_read_tcp()
    _linux_resolve_owners(sockets)
    with open("/proc/uptime") as fh:
        uptime = float(fh.read().split()[0])
    procs = {}
    for s in sockets:
        pid = s["pid"]
        if pid is None:
            continue
        if pid not in procs:
            procs[pid] = _linux_proc_info(pid, uptime)
        if procs[pid] is None:
            s["pid"] = None
    return sockets, {k: v for k, v in procs.items() if v}


# ---- macOS: lsof -F (machine-readable) + one batched ps ---------------------

def _lsof_endpoint(text, v6):
    host, _, port = text.rpartition(":")
    host = host.strip("[]").split("%")[0]  # drop [fe80::1%lo0] zone ids
    if host == "*":
        host = "::" if v6 else "0.0.0.0"
    return host, port


def _parse_lsof_f(text):
    """Parse `lsof -F pLftnT` output: one field per line, first char is the tag.

    'p' opens a process set, 'f' opens a file set inside it.
    """
    sockets, pid, user, cur = [], None, None, {}

    def flush():
        name, state = cur.get("n"), cur.get("st")
        if not name or state not in ("LISTEN", "ESTABLISHED"):
            return
        v6 = cur.get("t") == "IPv6"
        local, _, remote = name.partition("->")
        src_ip, src_port = _lsof_endpoint(local, v6)
        dst_ip, dst_port = _lsof_endpoint(remote, v6) if remote else (
            "::" if v6 else "0.0.0.0", "0")
        sockets.append({"proto": "tcp6" if v6 else "tcp", "state": state,
                        "src_ip": src_ip, "src_port": src_port,
                        "dst_ip": dst_ip, "dst_port": dst_port,
                        "pid": pid, "user": user})

    for line in text.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            flush(); cur = {}; pid = val; user = None
        elif tag == "L":
            user = val
        elif tag == "f":
            flush(); cur = {}
        elif tag == "n":
            cur["n"] = val
        elif tag == "t":
            cur["t"] = val
        elif tag == "T" and val.startswith("ST="):
            cur["st"] = val[3:]
    flush()
    return sockets


def _darwin_proc_info(pids):
    procs = {}
    fmt = "pid=,ppid=,user=,pcpu=,pmem=,vsz=,rss=,tty=,stat=,time=,comm="
    for i in range(0, len(pids), 400):  # keep argv short
        res = subprocess.run(["/bin/ps", "-o", fmt, "-p", ",".join(pids[i:i + 400])],
                             capture_output=True, text=True)
        for line in res.stdout.splitlines():
            f = line.split(None, 10)  # comm is last: it may contain spaces
            if len(f) < 11:
                continue
            pid, ppid, user, cpu, mem, vsz, rss, tty, stat, cpu_time, comm = f
            procs[pid] = {
                "USER": user, "ID": pid, "PPID": ppid, "%CPU": cpu, "%MEM": mem,
                "VSZ": vsz, "Memory_Usage": int(rss), "TTY": tty, "STAT": stat,
                "TIME": cpu_time, "PROCESSNAME": os.path.basename(comm),
                "EXE": comm if comm.startswith("/") else None,
            }
    return procs


def _collect_darwin():
    # Absolute paths on purpose: don't let a poisoned PATH pick the binary.
    res = subprocess.run(["/usr/sbin/lsof", "-nP", "-iTCP", "-F", "pLftnT"],
                         capture_output=True, text=True)
    # lsof exits 1 whenever it can't read something (normal without root), so the
    # return code says nothing about whether the output is usable.
    sockets = _parse_lsof_f(res.stdout)
    pids = sorted({s["pid"] for s in sockets if s["pid"]}, key=int)
    return sockets, _darwin_proc_info(pids)


# ---- Windows: iphlpapi / kernel32 / advapi32 via ctypes ---------------------

_DW = ctypes.c_uint32
_WIN_TCP_STATE = {2: "LISTEN", 5: "ESTABLISHED"}


class _TCP4Row(ctypes.Structure):  # MIB_TCPROW_OWNER_PID
    _fields_ = [("state", _DW), ("local_addr", _DW), ("local_port", _DW),
                ("remote_addr", _DW), ("remote_port", _DW), ("pid", _DW)]


class _TCP6Row(ctypes.Structure):  # MIB_TCP6ROW_OWNER_PID
    _fields_ = [("local_addr", ctypes.c_ubyte * 16), ("local_scope", _DW),
                ("local_port", _DW),
                ("remote_addr", ctypes.c_ubyte * 16), ("remote_scope", _DW),
                ("remote_port", _DW), ("state", _DW), ("pid", _DW)]


class _ProcessEntry(ctypes.Structure):  # PROCESSENTRY32W
    _fields_ = [("dwSize", _DW), ("cntUsage", _DW), ("th32ProcessID", _DW),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", _DW),
                ("cntThreads", _DW), ("th32ParentProcessID", _DW),
                ("pcPriClassBase", ctypes.c_int32), ("dwFlags", _DW),
                ("szExeFile", ctypes.c_wchar * 260)]


class _MemCounters(ctypes.Structure):  # PROCESS_MEMORY_COUNTERS
    _fields_ = [("cb", _DW), ("PageFaultCount", _DW),
                ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]


def _win_port(raw):
    # port sits in the low 16 bits, network byte order
    return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF)


def _win_rows(buf, row_type):
    """MIB_TCPTABLE_OWNER_PID is a DWORD count followed by `count` fixed-size rows."""
    count = struct.unpack_from("<I", buf, 0)[0]
    return (row_type * count).from_buffer_copy(buf, 4)


def _win_parse_tcp4(buf):
    return [{"proto": "tcp", "state": _WIN_TCP_STATE[r.state],
             "src_ip": socket.inet_ntoa(r.local_addr.to_bytes(4, "little")),
             "src_port": str(_win_port(r.local_port)),
             "dst_ip": socket.inet_ntoa(r.remote_addr.to_bytes(4, "little")),
             "dst_port": str(_win_port(r.remote_port)), "pid": str(r.pid)}
            for r in _win_rows(buf, _TCP4Row) if r.state in _WIN_TCP_STATE]


def _win_parse_tcp6(buf):
    return [{"proto": "tcp6", "state": _WIN_TCP_STATE[r.state],
             "src_ip": _ip6_str(bytes(r.local_addr)), "src_port": str(_win_port(r.local_port)),
             "dst_ip": _ip6_str(bytes(r.remote_addr)), "dst_port": str(_win_port(r.remote_port)),
             "pid": str(r.pid)}
            for r in _win_rows(buf, _TCP6Row) if r.state in _WIN_TCP_STATE]


@functools.lru_cache(maxsize=1)
def _win():
    """Bind the Win32 calls once. Explicit argtypes/restype are required: without
    them 64-bit handles get truncated to 32-bit ints."""
    c = ctypes
    api = types.SimpleNamespace(
        iph=c.WinDLL("iphlpapi", use_last_error=True),
        k32=c.WinDLL("kernel32", use_last_error=True),
        adv=c.WinDLL("advapi32", use_last_error=True))
    api.iph.GetExtendedTcpTable.argtypes = [c.c_void_p, c.POINTER(_DW), c.c_int,
                                            c.c_uint32, c.c_int, c.c_uint32]
    api.iph.GetExtendedTcpTable.restype = c.c_uint32
    k = api.k32
    k.CreateToolhelp32Snapshot.argtypes = [_DW, _DW]
    k.CreateToolhelp32Snapshot.restype = c.c_void_p
    k.Process32FirstW.argtypes = k.Process32NextW.argtypes = [c.c_void_p, c.POINTER(_ProcessEntry)]
    k.Process32FirstW.restype = k.Process32NextW.restype = c.c_int
    k.OpenProcess.argtypes = [_DW, c.c_int, _DW]
    k.OpenProcess.restype = c.c_void_p
    k.CloseHandle.argtypes = [c.c_void_p]
    k.CloseHandle.restype = c.c_int
    k.QueryFullProcessImageNameW.argtypes = [c.c_void_p, _DW, c.c_wchar_p, c.POINTER(_DW)]
    k.QueryFullProcessImageNameW.restype = c.c_int
    k.K32GetProcessMemoryInfo.argtypes = [c.c_void_p, c.POINTER(_MemCounters), _DW]
    k.K32GetProcessMemoryInfo.restype = c.c_int
    k.TerminateProcess.argtypes = [c.c_void_p, c.c_uint32]
    k.TerminateProcess.restype = c.c_int
    a = api.adv
    a.OpenProcessToken.argtypes = [c.c_void_p, _DW, c.POINTER(c.c_void_p)]
    a.OpenProcessToken.restype = c.c_int
    a.GetTokenInformation.argtypes = [c.c_void_p, c.c_int, c.c_void_p, _DW, c.POINTER(_DW)]
    a.GetTokenInformation.restype = c.c_int
    a.LookupAccountSidW.argtypes = [c.c_wchar_p, c.c_void_p, c.c_wchar_p, c.POINTER(_DW),
                                    c.c_wchar_p, c.POINTER(_DW), c.POINTER(c.c_int)]
    a.LookupAccountSidW.restype = c.c_int
    return api


def _win_table(api, family):
    size = _DW(0)
    api.iph.GetExtendedTcpTable(None, ctypes.byref(size), 0, family, 5, 0)  # 5 = OWNER_PID_ALL
    for _ in range(6):  # the table can grow between the two calls
        buf = ctypes.create_string_buffer(max(size.value, 4))
        rc = api.iph.GetExtendedTcpTable(buf, ctypes.byref(size), 0, family, 5, 0)
        if rc == 0:
            return buf.raw[:size.value]
        if rc != 122:  # ERROR_INSUFFICIENT_BUFFER
            raise OSError(rc, f"GetExtendedTcpTable failed with error {rc}")
    raise OSError("TCP table kept growing; giving up")


def _win_toolhelp(api):
    """One snapshot gives name + parent pid for every process."""
    snap = api.k32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if snap in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    out = {}
    try:
        entry = _ProcessEntry()
        entry.dwSize = ctypes.sizeof(_ProcessEntry)
        ok = api.k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            out[str(entry.th32ProcessID)] = {"name": entry.szExeFile,
                                             "ppid": str(entry.th32ParentProcessID)}
            ok = api.k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        api.k32.CloseHandle(snap)
    return out


def _win_owner(api, proc_handle):
    """'DOMAIN\\user' from the process token, or None when access is denied."""
    token = ctypes.c_void_p()
    if not api.adv.OpenProcessToken(proc_handle, 0x8, ctypes.byref(token)):  # TOKEN_QUERY
        return None
    try:
        need = _DW(0)
        api.adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(need))  # 1 = TokenUser
        if not need.value:
            return None
        buf = ctypes.create_string_buffer(need.value)
        if not api.adv.GetTokenInformation(token, 1, buf, need.value, ctypes.byref(need)):
            return None
        sid = ctypes.c_void_p.from_buffer(buf).value  # TOKEN_USER starts with the SID pointer
        name_len, dom_len = _DW(256), _DW(256)
        name, domain = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
        use = ctypes.c_int()
        if not api.adv.LookupAccountSidW(None, sid, name, ctypes.byref(name_len),
                                         domain, ctypes.byref(dom_len), ctypes.byref(use)):
            return None
        return f"{domain.value}\\{name.value}" if domain.value else name.value
    finally:
        api.k32.CloseHandle(token)


def _win_proc_info(api, pid, snap_entry):
    name = (snap_entry or {}).get("name", "")
    proc_name = name[:-4] if name.lower().endswith(".exe") else name
    info = {"USER": "", "ID": str(pid), "PPID": (snap_entry or {}).get("ppid"),
            "PROCESSNAME": proc_name,
            "EXE": None, "Memory_Usage": None}
    if pid in (0, 4):
        info["USER"] = "NT AUTHORITY\\SYSTEM"
        return info
    h = api.k32.OpenProcess(0x1000, 0, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return info  # protected process, or not elevated
    try:
        size = _DW(32768)
        path = ctypes.create_unicode_buffer(size.value)
        if api.k32.QueryFullProcessImageNameW(h, 0, path, ctypes.byref(size)):
            info["EXE"] = path.value
            info["MD5_FILE_HASH"] = _calculate_hash(path.value)
        mem = _MemCounters()
        mem.cb = ctypes.sizeof(_MemCounters)
        if api.k32.K32GetProcessMemoryInfo(h, ctypes.byref(mem), mem.cb):
            info["Memory_Usage"] = mem.WorkingSetSize // 1024
        info["USER"] = _win_owner(api, h) or ""
    finally:
        api.k32.CloseHandle(h)
    return info


def _collect_windows():
    api = _win()
    sockets = _win_parse_tcp4(_win_table(api, 2)) + _win_parse_tcp6(_win_table(api, 23))
    snap = _win_toolhelp(api)
    procs = {}
    for s in sockets:
        pid = s["pid"]
        if pid not in procs:
            procs[pid] = _win_proc_info(api, int(pid), snap.get(pid))
    return sockets, procs


def collect_snapshot():
    if sys.platform == "win32":
        return _collect_windows()
    if sys.platform.startswith("linux"):
        return _collect_linux()
    if sys.platform == "darwin":
        return _collect_darwin()
    raise RuntimeError(f"unsupported platform: {sys.platform}")


def get_hostname():
    """Retrieve the system hostname."""
    return socket.gethostname()


def run_scan(timestamp, hostname, proc_cache, process_info):
    """One collection pass.

    proc_cache maps a socket key -> its record for every socket seen on the
    previous pass. A socket is reported as a new connection the first time its
    key appears (so a long-lived process opening a *new* connection is caught),
    and as closed when its key disappears. Pass [] / {} to treat everything as new.
    """
    prev = proc_cache if isinstance(proc_cache, dict) else {}
    try:
        sockets, procs = collect_snapshot()
    except Exception as exc:
        # Fail loudly but keep state: a failed read must not look like "everything closed".
        print(f"[ERROR] Socket collection failed: {exc}", file=sys.stderr)
        return prev, {"connections": [], "processes": {}, "matched": [], "exited": []}

    now = datetime.now(timezone.utc).isoformat()
    current, new_conns = {}, []
    for s in sockets:
        key = (s["pid"], s["proto"], s["src_ip"], s["src_port"], s["dst_ip"], s["dst_port"])
        if key in prev:
            current[key] = prev[key]  # keep the original first_seen
            continue
        rec = dict(procs.get(s["pid"]) or _unknown_proc(s))
        if rec.get("USER") is None:
            rec["USER"] = s.get("user")
        rec.update(proto=s["proto"], state=s["state"],
                   src_ip=s["src_ip"], src_port=s["src_port"],
                   dst_ip=s["dst_ip"], dst_port=s["dst_port"],
                   first_seen=now, last_seen=None)
        current[key] = rec
        new_conns.append(rec)

    exited = []
    for key, rec in prev.items():
        if key in current:
            continue
        rec["last_seen"] = now
        exited.append(rec)
        print(f"[INFO] Socket closed: {rec.get('PROCESSNAME')} (PID {rec.get('ID')}) "
              f"{rec['src_ip']}:{rec['src_port']} -> {rec['dst_ip']}:{rec['dst_port']} at {now}")
        # Only persist what matters: listeners and off-host connections, not every
        # loopback/ephemeral close (browsers alone would flood the log).
        if rec["state"] == "LISTEN" or not _is_local(rec["dst_ip"]):
            save_to_task_log(rec)

    return current, {"connections": new_conns, "processes": procs, "matched": [], "exited": exited}


def stamp_process(process):
    """Stamp process with information."""
    return {**process, 
    "timestamp": datetime.now(timezone.utc).isoformat(), 
    "hostname": get_hostname(), 
    "ip": get_outbound_ip(),
    "os":  platform.uname().system
    }
def print_process_info(beat):
    # this is usually utilized for standalone daemon runs, or script runs
    if "severity" not in beat.keys():
        
        first_seen = beat.get("first_seen")
        
        state = beat.get("state")
        
        PID = beat.get("ID")
        
        src_ip = beat.get("src_ip")
        
        dst_ip = beat.get("dst_ip")

        memory_usage = beat.get("Memory_Usage")
        
        proc_name = beat.get('PROCESSNAME')

        src_port = beat.get("src_port")

        dst_port = beat.get("dst_port")

        printout = f"[INFO] {first_seen} A socket is {state} on PID {PID}: Source: {src_ip}:{src_port} Dest: {dst_ip}:{dst_port} Memory: {memory_usage} kb ProcessName: {proc_name}"
        
def kill_windows_task(pid):
    try:
        pid = int(pid)
        if pid in (0, 4, os.getpid()):
            raise ValueError(f"refusing to kill PID {pid}")
        api = _win()
        h = api.k32.OpenProcess(0x0001, 0, pid)  # PROCESS_TERMINATE
        if not h:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not api.k32.TerminateProcess(h, 1):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            api.k32.CloseHandle(h)
    except Exception as e:
        print(e)
def save_to_task_log(procdata):
    with open(f"{get_hostname()}.log","a") as json_file:
        json_file.write(json.dumps(procdata)+"\n")

def init_task_log():
    if not os.path.exists(f"{get_hostname()}.json"):
        with open(f"{get_hostname()}.log","w") as json_file:
            pass

def kill_unix_task(pid):
    try:
        if pid is None:
            raise ValueError("socket owner unknown (run as root to resolve it)")
        pid = int(pid)
        if pid in (0, 1, os.getpid()):
            raise ValueError(f"refusing to kill PID {pid}")
        os.kill(pid, signal.SIGKILL)
    except Exception as e:
        print(e)

def pql_query(query: str, heartbeat_data: list, ps_list: list):
    # Query Format
    # <DIRECTIVE (Kill/Report)> <PARENT_PROC_NAME_PATTERN> <PARENT_PROC_CHILD_PATTERN> <DEST_HOST> <PORT>
    
    item = query.split(" ")
    
    try:
        directives = ["command","parent","child","dst_host","dst_port"]
        params = dict(zip(directives,item))
        if params["command"] != "wldefine":
            assert len(params.keys()) == len(directives)
    except Exception as e:
        pass
    if params["command"] not in ("Kill","Report","Save","wldefine"):
        print("Command has to be 'Kill' or 'Report' or 'Save' or 'wldefine'")
        return
    if params["command"] == "wldefine":
        notation = params["parent"]
        ip_list(notation)
        return
    query_exec = lambda beat_arg: all((
        _proc_matches(beat_arg, params["child"]),
        beat_arg["dst_ip"] not in GLOBAL_IP_WHITELIST if params["command"] == "Kill" else True, # Whitelist only concerns task kill activity
        any((
            beat_arg["dst_ip"] == params["dst_host"] if params["dst_host"] !='*' else True,
            beat_arg["dst_ip"] in ip_list(params["dst_host"]) if params["dst_host"] !='*' and not _is_local(beat_arg["dst_ip"]) else False,
            not _is_local(beat_arg["dst_ip"]) if params["dst_host"] =='nonlocal' else False
            
        )),
        any((
            beat_arg["dst_port"] == params["dst_port"] if params["dst_port"] !='*' else True,
            beat_arg["dst_port"] not in ("80","443","22","21","25","53","135","110","143","443","3389") if params["dst_port"] == 'nsp' else False
        ))
    ))
    query_proc_name = lambda heartbeat: [beat_match for beat_match in heartbeat_data if query_exec(beat_match)]
    matching_names = query_proc_name(heartbeat_data)
    match_final = []
    for matches in matching_names:
        matches = process_enhancement(matches)
        
        if params["command"] == "Kill":
            # print(f"!!! KILL", end=' ')
            # prioritize parent PID, kill the process from it's root
            kill_windows_task(matches["ID"]) if sys.platform == "win32" else kill_unix_task(matches["ID"])
        if params["command"] == "Save":
            save_to_task_log(matches)
          
        # else:
        #     print(f"!!! REPORT", end=' ')

        # print(f"{matches}")
        
        # matches["command"] = params["command"]
        
        # if params["command"] == "Report":
        #     print(matches)
            
        match_final.append(matches)

    return match_final

def tabulate_local(data):
    if data:
        headers = list(data[0].keys())
        # Determine maximum width for each column
        col_widths = {header: len(header) for header in headers}
        for row_dict in data:
            for header in headers:
                col_widths[header] = max(col_widths[header], len(str(row_dict.get(header, ''))))

        # Print header row
        header_line = " | ".join(f"{h:<{col_widths[h]}}" for h in headers)
        print(header_line)
        print("-" * len(header_line))

        # Print data rows
        for row_dict in data:
            row_line = " | ".join(f"{str(row_dict.get(h, '')):<{col_widths[h]}}" for h in headers)
            print(row_line)

    

    pass

def wrap_loop_func():
    pass
if __name__ == "__main__":
    init_task_log()
    load_receivers()
    print(r"""
       _____            _    ______ __  __ 
  / ____|          | |  |  ____|  \/  |
 | (___   ___   ___| | _| |__  | \  / |
  \___ \ / _ \ / __| |/ /  __| | |\/| |
  ____) | (_) | (__|   <| |____| |  | |
 |_____/ \___/ \___|_|\_\______|_|  |_|
                                       
                                       
    """)

    print("Do you know who are you talking to.. ?")
    print("")
    print("")

    timestamp = datetime.now(timezone.utc).isoformat()
    
    hostname = get_hostname()

    proc_cache = []
    
    print(f"\n[+] Network Activity Scan - {timestamp} (Hostname: {hostname})")
    
    process_heartbeat = {
        "connections":[],
        "processes":[],
        "matched":[],
        "exited": []
    }
    # if indexer_host:
    if INTEGRATE_URL:
        print(f"[+] Shuffle URL: {INTEGRATE_URL}")
    else:
        print("[!] Shuffle URL is not configured, skipping SOAR integration..")
    proc_cache,process_heartbeat = run_scan(
                    timestamp,hostname,proc_cache,process_heartbeat
    )
    if cli_args.interactive or INTERACTIVE:
        
        print("Welcome to SockEm's Interactive mode",end='\n\n')
        print("PQL Format [<Kill/Report/Save> <ParentPID/*> <ChildProcessName/*> <Host/nonlocal/*> <port/nsp>]",end='\n\n')
        print("nsp: Non-Standard Port --> Refer to IANA standard port for this")
        print("nonlocal: Anything besides localhost",end='\n\n')
        print("Please enter your PQL: ")
            
        while True:            
            try:        
                pql = input("query>> ")

                result = pql_query(
                    pql, 
                    process_heartbeat["connections"],
                    process_heartbeat["processes"]
                )
                
                #tabulate_local(result)
                proc_cache = []
                proc_cache,process_heartbeat = run_scan(
                    timestamp,hostname,proc_cache,process_heartbeat
                )
            except KeyboardInterrupt as ke:
                break
            except Exception as e:
                raise Exception(e)
            
    elif not cli_args.interactive:
   
        with open("search.pql","r") as pql_data:
            pql_data = pql_data
        start_time = datetime.now()

        while True:
            end_time = datetime.now()
        
            duration = end_time - start_time

            seconds = duration.seconds

            if seconds >= 60:
                start_time = datetime.now()
                with open("search.pql","r") as pql_data:
                    pql_data = pql_data
            try:
                pql_result = [] # result for pql queries
                try:                    
                    with open("search.pql","r") as pql_data:
                        GLOBAL_IP_WHITELIST.clear()
                        pql_items = pql_data.readlines()
                        with ThreadPoolExecutor(max_workers=len(pql_items)) as executor:
                            for pql in pql_items:
                                pql = pql.strip()
                                if not pql.startswith("#") and not (pql == ""):
                                    # skip comment lines
                                    start = time.time()
                                    pql_result_temp = pql_query(
                                        pql,
                                        process_heartbeat["connections"],
                                        process_heartbeat["processes"]
                                    )
                                    future = executor.submit(
                                        pql_query, 
                                        pql,process_heartbeat["connections"],
                                        process_heartbeat["processes"]
                                    )
                                    pql_result_temp = future.result()
                                    if pql_result_temp:
                                        pql_result.extend(pql_result_temp)
                                    end = time.time()
                                    #print(f"[INFO] Extraction Time Elapsed: {(end - start):.2f}")

                        if len(pql_result) > 0:
                            print(pql_result)
                except FileNotFoundError as fe:
                    print("No search.pql specified.. Skipping. Define your search.pql on non interactive mode")
                if INTEGRATE_URL:
                    
                    for event in pql_result:
                        stamped = stamp_process(event)
                        stamped["type"] = "pql_result"
                        
                    for event in process_heartbeat["exited"]:
                        stamped = stamp_process(event)
                        stamped["type"] = "exited"
                        save_to_task_log(stamped)
                        
                if not DAEMONIZE:
                    break
                
                #time.sleep(1.5)
                
                proc_cache,process_heartbeat = run_scan(
                    timestamp,hostname,proc_cache,process_heartbeat
                )
            except Exception as e:
                raise Exception(e)
                #print(f"[ERROR] An error occurred: {e}", file=sys.stderr)
                continue
