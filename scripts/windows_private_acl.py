"""Fail-closed current-user controls on Windows NTFS-style local ACLs.

Only the current process user and Windows SYSTEM are permitted explicit
full-access ACEs. This helper never reads login credentials or account data.
Unsupported descriptors, reparse points, remote volumes and errors are
rejected. Administratively privileged accounts are outside the threat model.
"""
from __future__ import annotations

import os
from pathlib import Path
import re

_SID = re.compile(r"S-1-[0-9]+(?:-[0-9]+){1,15}\Z")
_ACE = re.compile(r"\(A;([^;]*);([^;]*);;;([^;)]+)\)")


class PrivateAclError(OSError):
    pass


def owner_only_sddl(sddl: str, current_sid: str, *, directory: bool) -> bool:
    """Conservative whitelist for the exact private descriptor we create.

    No deny/object/conditional/inherited/unknown ACE is accepted; don't try
    to infer effective access for an arbitrary Windows security descriptor.
    """
    if not _SID.fullmatch(current_sid) or type(sddl) is not str or len(sddl)>4096:return False
    match=re.fullmatch(r"O:([^:]+?)D:(P(?:AI|AR)*)(" + r"\(.*\)" + r")",sddl)
    if not match:return False
    owner,_,aces=match.groups()
    if owner != current_sid and not (current_sid=="S-1-5-18" and owner=="SY"):return False
    offset=0;seen=set()
    for ace in _ACE.finditer(aces):
        if ace.start()!=offset:return False
        offset=ace.end()
        flags,rights,principal=ace.groups()
        if flags!=("OICI" if directory else "") or rights not in ("FA","0x1f01ff"):return False
        if principal=="SY":principal="S-1-5-18"
        if principal not in (current_sid,"S-1-5-18") or principal in seen:return False
        seen.add(principal)
    return offset==len(aces) and current_sid in seen


def _native():
    if os.name!="nt":raise PrivateAclError("Windows ACL APIs not available.")
    import ctypes as c
    from ctypes import wintypes as w
    kernel=c.WinDLL("kernel32",use_last_error=True)
    advapi=c.WinDLL("advapi32",use_last_error=True)
    return c,w,kernel,advapi


def _current_sid():
    c,w,k,a=_native()
    k.GetCurrentProcess.restype=w.HANDLE
    k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
    k.LocalFree.argtypes=[w.HLOCAL];k.LocalFree.restype=w.HLOCAL
    a.OpenProcessToken.argtypes=[w.HANDLE,w.DWORD,c.POINTER(w.HANDLE)];a.OpenProcessToken.restype=w.BOOL
    a.GetTokenInformation.argtypes=[w.HANDLE,c.c_int,c.c_void_p,w.DWORD,c.POINTER(w.DWORD)];a.GetTokenInformation.restype=w.BOOL
    a.ConvertSidToStringSidW.argtypes=[c.c_void_p,c.POINTER(w.LPWSTR)];a.ConvertSidToStringSidW.restype=w.BOOL
    token=w.HANDLE();size=w.DWORD()
    if not a.OpenProcessToken(k.GetCurrentProcess(),0x0008,c.byref(token)):raise PrivateAclError("Current-user SID unavailable.")
    try:
        a.GetTokenInformation(token,1,None,0,c.byref(size))
        if not 0<size.value<=65536:raise PrivateAclError("Current-user SID unavailable.")
        buf=c.create_string_buffer(size.value)
        if not a.GetTokenInformation(token,1,buf,size,c.byref(size)):raise PrivateAclError("Current-user SID unavailable.")
        # TOKEN_USER begins with SID_AND_ATTRIBUTES; its first field is PSID.
        psid=c.cast(buf,c.POINTER(c.c_void_p))[0];out=w.LPWSTR()
        if not a.ConvertSidToStringSidW(psid,c.byref(out)):raise PrivateAclError("Current-user SID unavailable.")
        try:sid=out.value
        finally:k.LocalFree(c.cast(out,w.HLOCAL))
        if not sid or not _SID.fullmatch(sid):raise PrivateAclError("Current-user SID unavailable.")
        return sid
    finally:k.CloseHandle(token)


def _path(path,*,new=False):
    c,w,k,_=_native()
    p=Path(path).absolute()
    if not re.fullmatch(r"[A-Za-z]:",p.drive):raise PrivateAclError("Private control requires a local drive.")
    k.GetDriveTypeW.argtypes=[w.LPCWSTR];k.GetDriveTypeW.restype=w.UINT
    if k.GetDriveTypeW(p.anchor)!=3:raise PrivateAclError("Private control requires a fixed local volume.")
    k.GetFileAttributesW.argtypes=[w.LPCWSTR];k.GetFileAttributesW.restype=w.DWORD
    for part in ((list(p.parents)) if new else [p,*p.parents]):
        attrs=k.GetFileAttributesW(str(part))
        if attrs==0xffffffff or attrs&0x400:raise PrivateAclError("Untrusted reparse point or path.")
    return p


def verify_private(path,*,directory):
    c,w,k,a=_native();p=_path(path);sid=_current_sid()
    if not (p.is_dir() if directory else p.is_file()):raise PrivateAclError("Private control has wrong file type.")
    info=0x1|0x4  # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
    a.GetNamedSecurityInfoW.argtypes=[w.LPWSTR,c.c_int,w.DWORD,c.POINTER(c.c_void_p),c.c_void_p,
                                     c.POINTER(c.c_void_p),c.c_void_p,c.POINTER(c.c_void_p)]
    a.GetNamedSecurityInfoW.restype=w.DWORD
    a.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes=[c.c_void_p,w.DWORD,w.DWORD,c.POINTER(w.LPWSTR),c.POINTER(w.ULONG)]
    a.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype=w.BOOL
    k.LocalFree.argtypes=[w.HLOCAL];k.LocalFree.restype=w.HLOCAL
    owner=c.c_void_p();dacl=c.c_void_p();sd=c.c_void_p()
    code=a.GetNamedSecurityInfoW(str(p),1,info,c.byref(owner),None,c.byref(dacl),None,c.byref(sd))
    if code or not sd.value:raise PrivateAclError("Cannot read private Windows ACL.")
    try:
        if not owner.value or not dacl.value:raise PrivateAclError("Missing private Windows DACL.")
        out=w.LPWSTR()
        if not a.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,1,info,c.byref(out),None):
            raise PrivateAclError("Cannot validate private Windows ACL.")
        try:ok=owner_only_sddl(out.value,sid,directory=directory)
        finally:k.LocalFree(c.cast(out,w.HLOCAL))
        if not ok:raise PrivateAclError("Private Windows ACL is not protected owner-only.")
    finally:k.LocalFree(c.cast(sd,w.HLOCAL))


def _create(path,*,directory):
    c,w,k,a=_native();p=_path(path,new=True);sid=_current_sid()
    class SECURITY_ATTRIBUTES(c.Structure):
        _fields_=[("nLength",w.DWORD),("lpSecurityDescriptor",c.c_void_p),("bInheritHandle",w.BOOL)]
    flags="OICI" if directory else ""
    principals=[sid] if sid=="S-1-5-18" else [sid,"SY"]
    sddl="O:"+sid+"D:P"+"".join(f"(A;{flags};FA;;;{principal})" for principal in principals)
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes=[w.LPCWSTR,w.DWORD,c.POINTER(c.c_void_p),c.POINTER(w.ULONG)]
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype=w.BOOL
    k.LocalFree.argtypes=[w.HLOCAL];k.LocalFree.restype=w.HLOCAL
    k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
    sd=c.c_void_p()
    if not a.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,1,c.byref(sd),None):
        raise PrivateAclError("Cannot construct private Windows ACL.")
    sa=SECURITY_ATTRIBUTES(c.sizeof(SECURITY_ATTRIBUTES),sd,False)
    try:
        if directory:
            k.CreateDirectoryW.argtypes=[w.LPCWSTR,c.POINTER(SECURITY_ATTRIBUTES)];k.CreateDirectoryW.restype=w.BOOL
            if not k.CreateDirectoryW(str(p),c.byref(sa)):
                raise PrivateAclError("Cannot create exclusive private directory.")
            try:verify_private(p,directory=True)
            except BaseException:
                p.rmdir()
                raise
            return p
        k.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,c.POINTER(SECURITY_ATTRIBUTES),w.DWORD,w.DWORD,w.HANDLE]
        k.CreateFileW.restype=w.HANDLE
        # Exclusive CREATE_NEW; allow only READ_CONTROL inspection while the
        # empty file handle is open; no bytes written before verification.
        handle=k.CreateFileW(str(p),0x40000000,0x1,c.byref(sa),1,0x80,None)
        if handle in (None,c.c_void_p(-1).value):raise PrivateAclError("Cannot create exclusive private file.")
        try:
            verify_private(p,directory=False)
            import msvcrt
            fd=msvcrt.open_osfhandle(handle,os.O_WRONLY|os.O_BINARY)
        except BaseException:
            k.CloseHandle(handle)
            p.unlink(missing_ok=True)
            raise
        return fd
    finally:k.LocalFree(c.cast(sd,w.HLOCAL))


def create_directory(path):
    return _create(path,directory=True)


def create_file(path):
    return _create(path,directory=False)
