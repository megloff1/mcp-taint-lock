# SPDX-License-Identifier: GPL-3.0-or-later
"""Windows 64-bit kernel32/ntdll process-tree & dead-parent lookup helpers."""

from __future__ import annotations

import ctypes
import os


def read_windows_proc(pid: int) -> tuple[int, str, str] | None:
    """Return (ppid, exe_name, starttime) via Toolhelp32W + GetProcessTimes."""
    if os.name != "nt":
        return None
    try:
        from ctypes import wintypes

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        for fn, a, r in [
            (k32.CreateToolhelp32Snapshot, [wintypes.DWORD, wintypes.DWORD], wintypes.HANDLE),
            (k32.Process32FirstW, [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)], wintypes.BOOL),
            (k32.Process32NextW, [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)], wintypes.BOOL),
            (k32.OpenProcess, [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE),
            (k32.GetProcessTimes, [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4, wintypes.BOOL),
            (k32.CloseHandle, [wintypes.HANDLE], wintypes.BOOL),
        ]:
            fn.argtypes, fn.restype = a, r

        snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
        if not snap or snap == ctypes.c_void_p(-1).value:
            return None
        try:
            entry = PROCESSENTRY32W(dwSize=ctypes.sizeof(PROCESSENTRY32W))
            ok = k32.Process32FirstW(snap, ctypes.byref(entry))
            ppid, comm = 0, ""
            while ok:
                if entry.th32ProcessID == pid:
                    ppid, comm = int(entry.th32ParentProcessID), str(entry.szExeFile)
                    break
                ok = k32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            k32.CloseHandle(snap)
        if not comm:
            return None
        starttime = ""
        hproc = k32.OpenProcess(0x1000, False, pid)
        if hproc:
            try:
                ct, et, kt, ut = (wintypes.FILETIME() for _ in range(4))
                if k32.GetProcessTimes(hproc, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                    starttime = str((ct.dwHighDateTime << 32) | ct.dwLowDateTime)
            finally:
                k32.CloseHandle(hproc)
        return ppid, comm, starttime
    except Exception:
        return None


def nt_query_ppid(pid: int) -> int | None:
    """Fallback via ntdll.NtQueryInformationProcess for recently exited MSYS2 wrappers."""
    if os.name != "nt":
        return None
    try:
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        nt = ctypes.WinDLL("ntdll", use_last_error=True)
        k32.OpenProcess.argtypes, k32.OpenProcess.restype = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE
        k32.CloseHandle.argtypes, k32.CloseHandle.restype = [wintypes.HANDLE], wintypes.BOOL
        nt.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p]
        nt.NtQueryInformationProcess.restype = wintypes.LONG
        hproc = k32.OpenProcess(0x1000, False, pid)
        if not hproc:
            return None
        try:
            pbi = (ctypes.c_void_p * 6)()
            if nt.NtQueryInformationProcess(hproc, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), None) == 0 and pbi[5]:
                return int(pbi[5])
        finally:
            k32.CloseHandle(hproc)
    except Exception:
        return None
    return None
