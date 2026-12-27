#!/usr/bin/env python3
"""jwtscan - extract JWTs and opaque tokens from a running process's memory.

Linux / macOS / Windows.  For debugging & forensics on processes you own.

  Linux   : /proc/PID/mem + pagemap          (no extra privilege for same-user)
  Windows : OpenProcess + ReadProcessMemory   (ctypes -> kernel32)
  macOS   : task_for_pid + mach_vm_read        (ctypes -> libSystem; needs sudo,
            and SIP/hardened-runtime may still refuse Apple-signed targets)

Usage:
  jwtscan.py PID [--show-token] [--json FILE] [--filter SUB]
  jwtscan.py PID --no-opaque       # skip opaque token scan (JWT only)
  jwtscan.py PID --no-color        # disable colored output

NOTE: the Windows reader (OpenProcess+ReadProcessMemory) is tested and working;
the macOS reader is still untested (this machine is Linux). A portable fallback
that works everywhere is a debugger core dump, then --file: lldb/gcore (unix)
or a WER/Task-Manager .dmp (Windows). See --help-dump.
"""
import sys, os, re, base64, json, time, argparse, platform

PAGE = 4096
USE_COLOR = hasattr(sys.stdout, 'isatty') and sys.stdout.isatty()

def _c(code, text):
    return f'\033[{code}m{text}\033[0m' if USE_COLOR else str(text)

def red(t):    return _c('91', t)
def green(t):  return _c('92', t)
def yellow(t): return _c('93', t)
def blue(t):   return _c('94', t)
def cyan(t):   return _c('96', t)
def dim(t):    return _c('2', t)
def bold(t):   return _c('1', t)

TYPE_COLORS = {
    'anthropic_access':  yellow,
    'anthropic_refresh': red,
    'anthropic_api':     red,
    'bearer_generic':    cyan,
}
JWT_RE = re.compile(rb'eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}')

# sk-ant-* tokens are a fixed 108 chars total = 13-char prefix + 95-char
# base64url suffix. Exact {95} stops the regex from swallowing trailing bytes
# of adjacent memory (which produced garbage-suffixed matches).
OPAQUE_PATTERNS = [
    ('anthropic_access',  re.compile(rb'sk-ant-oat01-[A-Za-z0-9_-]{95}')),
    ('anthropic_refresh', re.compile(rb'sk-ant-ort01-[A-Za-z0-9_-]{95}')),
    ('anthropic_api',     re.compile(rb'sk-ant-api03-[A-Za-z0-9_-]{95}')),
    ('bearer_generic',    re.compile(rb'(?:Bearer |bearer )((?!sk-ant-)[A-Za-z0-9_.-]{40,})')),
]


# --------------------------------------------------------------------------- #
#  Memory readers: each yields (vaddr, bytes) for readable regions.           #
#  A reader may also be given a dump file to scan instead of a live process.  #
# --------------------------------------------------------------------------- #

def read_linux(pid):
    """Resident pages only, via pagemap, so we never block on swapped/IO pages."""
    import struct
    with open(f'/proc/{pid}/maps') as f:
        maps = [l for l in f]
    mem = open(f'/proc/{pid}/mem', 'rb', 0)
    pm = open(f'/proc/{pid}/pagemap', 'rb', 0)
    try:
        for line in maps:
            parts = line.split(None, 5)
            a, b = (int(x, 16) for x in parts[0].split('-'))
            perms = parts[1]
            name = parts[5].strip() if len(parts) > 5 else ''
            if 'r' not in perms or name.startswith('[v'):
                continue
            cur = a
            while cur < b:
                npages = min(4096, (b - cur) // PAGE)
                pm.seek(cur // PAGE * 8)
                raw = pm.read(npages * 8)
                if not raw:
                    break
                ents = struct.unpack(f'<{len(raw) // 8}Q', raw)
                i = 0
                while i < len(ents):
                    if not ents[i] >> 62:
                        i += 1
                        continue
                    j = i
                    while j < len(ents) and (ents[j] >> 62):
                        j += 1
                    va = cur + i * PAGE
                    try:
                        mem.seek(va)
                        yield va, mem.read((j - i) * PAGE)
                    except OSError:
                        pass
                    i = j
                cur += len(ents) * PAGE
    finally:
        mem.close()
        pm.close()


def read_windows(pid):
    import ctypes as C
    from ctypes import wintypes as W
    k = C.WinDLL('kernel32', use_last_error=True)

    PROCESS_VM_READ = 0x0010
    PROCESS_QUERY_INFORMATION = 0x0400
    MEM_COMMIT = 0x1000
    PAGE_GUARD = 0x100
    PAGE_NOACCESS = 0x01

    class MBI(C.Structure):
        _fields_ = [('BaseAddress', C.c_void_p), ('AllocationBase', C.c_void_p),
                    ('AllocationProtect', W.DWORD), ('PartitionId', W.WORD),
                    ('RegionSize', C.c_size_t), ('State', W.DWORD),
                    ('Protect', W.DWORD), ('Type', W.DWORD)]

    k.OpenProcess.restype = W.HANDLE
    k.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    k.VirtualQueryEx.restype = C.c_size_t
    k.VirtualQueryEx.argtypes = [W.HANDLE, C.c_void_p, C.POINTER(MBI), C.c_size_t]
    k.ReadProcessMemory.argtypes = [W.HANDLE, C.c_void_p, C.c_void_p,
                                    C.c_size_t, C.POINTER(C.c_size_t)]

    h = k.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not h:
        raise PermissionError(f'OpenProcess failed (err {C.get_last_error()}); '
                              'run elevated or check the PID')
    try:
        addr = 0
        mbi = MBI()
        while k.VirtualQueryEx(h, C.c_void_p(addr), C.byref(mbi), C.sizeof(mbi)):
            base = mbi.BaseAddress or 0
            size = mbi.RegionSize
            readable = (mbi.State == MEM_COMMIT
                        and not (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))
                        and mbi.Protect != 0)
            if readable:
                buf = (C.c_char * size)()
                got = C.c_size_t(0)
                if k.ReadProcessMemory(h, C.c_void_p(base), buf, size, C.byref(got)):
                    yield base, bytes(buf[:got.value])
            addr = base + size
            if addr == 0:
                break
    finally:
        k.CloseHandle(h)


def read_macos(pid):
    import ctypes as C
    from ctypes.util import find_library
    libc = C.CDLL(find_library('c'), use_errno=True)

    KERN_SUCCESS = 0
    VM_REGION_BASIC_INFO_64 = 9
    VM_PROT_READ = 0x1
    # mach_task_self is a macro over the global symbol mach_task_self_
    mach_task_self = C.c_uint.in_dll(libc, 'mach_task_self_').value

    libc.task_for_pid.argtypes = [C.c_uint, C.c_int, C.POINTER(C.c_uint)]
    libc.mach_vm_region.argtypes = [C.c_uint, C.POINTER(C.c_uint64),
                                    C.POINTER(C.c_uint64), C.c_int,
                                    C.c_void_p, C.POINTER(C.c_uint),
                                    C.POINTER(C.c_uint)]
    libc.mach_vm_read.argtypes = [C.c_uint, C.c_uint64, C.c_uint64,
                                  C.POINTER(C.c_void_p), C.POINTER(C.c_uint)]

    class VMInfo(C.Structure):
        _fields_ = [('protection', C.c_int), ('max_protection', C.c_int),
                    ('inheritance', C.c_uint), ('shared', C.c_uint),
                    ('reserved', C.c_uint), ('offset', C.c_uint64),
                    ('behavior', C.c_int), ('user_wired_count', C.c_ushort)]

    task = C.c_uint(0)
    kr = libc.task_for_pid(mach_task_self, pid, C.byref(task))
    if kr != KERN_SUCCESS:
        raise PermissionError(f'task_for_pid failed (kr={kr}); run with sudo. '
                              'SIP/hardened-runtime targets may still be denied.')

    addr = C.c_uint64(0)
    while True:
        size = C.c_uint64(0)
        info = VMInfo()
        count = C.c_uint(C.sizeof(info) // 4)
        obj = C.c_uint(0)
        kr = libc.mach_vm_region(task, C.byref(addr), C.byref(size),
                                 VM_REGION_BASIC_INFO_64, C.byref(info),
                                 C.byref(count), C.byref(obj))
        if kr != KERN_SUCCESS:
            break
        if info.protection & VM_PROT_READ:
            data = C.c_void_p(0)
            dcount = C.c_uint(0)
            if libc.mach_vm_read(task, addr, size, C.byref(data),
                                 C.byref(dcount)) == KERN_SUCCESS:
                yield addr.value, C.string_at(data, dcount.value)
        addr = C.c_uint64(addr.value + size.value)


def read_file(path):
    """Scan a core dump / .dmp / raw memory image. vaddr is the file offset."""
    with open(path, 'rb') as f:
        overlap = b''
        off = 0
        while True:
            chunk = f.read(64 << 20)
            if not chunk:
                break
            if overlap:
                yield off - len(overlap), overlap + chunk
            else:
                yield off, chunk
            overlap = chunk[-4096:]
            off += len(chunk)


# --------------------------------------------------------------------------- #
#  Shared scan / decode (OS-independent)                                       #
# --------------------------------------------------------------------------- #

def b64json(seg):
    return json.loads(base64.urlsafe_b64decode(seg + b'=' * (-len(seg) % 4)))


def scan(regions):
    seen = {}
    total = 0
    carry = b''        # tail of previous chunk, so matches survive boundaries
    carry_va = 0
    for va, chunk in regions:
        total += len(chunk)
        buf = carry + chunk
        base = carry_va if carry else va
        for m in JWT_RE.finditer(buf):
            tok = m.group()
            try:
                h, p, _ = tok.split(b'.')
                header, claims = b64json(h), b64json(p)
            except Exception:
                continue
            key = claims.get('jti') or tok.decode()
            rec = seen.get(key)
            if rec is None:
                rec = {'token': tok.decode(), 'header': header, 'claims': claims,
                       'copies': 0, 'vaddr': base + m.start()}
                seen[key] = rec
            rec['copies'] += 1
            if len(tok) > len(rec['token']):
                rec['token'] = tok.decode()
        carry = buf[-4096:]
        carry_va = base + max(0, len(buf) - 4096)
    return list(seen.values()), total


def scan_opaque(regions):
    """Find non-JWT tokens (API keys, opaque access/refresh tokens)."""
    seen = {}
    total = 0
    carry = b''
    carry_va = 0
    for va, chunk in regions:
        total += len(chunk)
        buf = carry + chunk
        base = carry_va if carry else va
        for label, pat in OPAQUE_PATTERNS:
            for m in pat.finditer(buf):
                tok = m.group(1) if m.lastindex else m.group()
                key = tok.decode(errors='replace')
                if key not in seen:
                    seen[key] = {'token': key, 'type': label,
                                 'copies': 0, 'vaddr': base + m.start()}
                seen[key]['copies'] += 1
        carry = buf[-4096:]
        carry_va = base + max(0, len(buf) - 4096)
    return list(seen.values()), total


def fmt_exp(claims):
    exp = claims.get('exp')
    if not isinstance(exp, (int, float)):
        return ''
    return ('EXPIRED' if exp < time.time() else 'valid') + f' until {time.ctime(exp)}'


READERS = {'Linux': read_linux, 'Windows': read_windows, 'Darwin': read_macos}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('pid', nargs='?', type=int, help='target process id')
    ap.add_argument('--file', help='scan a core dump / .dmp image instead of a live PID')
    ap.add_argument('--show-token', action='store_true')
    ap.add_argument('--json', metavar='FILE', help='write full records to FILE (0600)')
    ap.add_argument('--filter', metavar='SUB')
    ap.add_argument('--no-opaque', action='store_true',
                    help='skip opaque token scan (API keys, bearer tokens)')
    ap.add_argument('--no-color', action='store_true',
                    help='disable colored output')
    args = ap.parse_args()

    global USE_COLOR
    if args.no_color:
        USE_COLOR = False

    if args.file:
        regions = read_file(args.file)
        src = args.file
    else:
        if args.pid is None:
            ap.error('give a PID or --file')
        osname = platform.system()
        reader = READERS.get(osname)
        if reader is None:
            sys.exit(f'unsupported OS: {osname}')
        if osname == 'Linux' and not os.path.isdir(f'/proc/{args.pid}'):
            sys.exit(f'no such process: {args.pid}')
        regions = reader(args.pid)
        src = f'pid {args.pid} on {osname}'

    try:
        recs, total = scan(regions)
    except PermissionError as e:
        sys.exit(str(e))

    if args.filter:
        s = args.filter
        recs = [r for r in recs if s in r['token']
                or s in str(r['claims'].get('iss', ''))
                or s in str(r['claims'].get('aud', ''))]
    recs.sort(key=lambda r: -r['copies'])

    hdr = bold(f'=== JWT Tokens ===')
    print(f'\n{hdr}')
    print(f'scanned {bold(f"{total:,}")} bytes from {cyan(src)}; {bold(str(len(recs)))} distinct JWT(s)\n')
    for i, r in enumerate(recs, 1):
        c = r['claims']
        exp_str = fmt_exp(c)
        exp_colored = red(exp_str) if 'EXPIRED' in exp_str else green(exp_str)
        iss = repr(c.get('iss'))
        aud = repr(c.get('aud'))
        alg = r['header'].get('alg')
        va = f'0x{r["vaddr"]:x}'
        print(f"{bold(f'#{i}')}  iss={blue(iss)} aud={blue(aud)} "
              f"alg={yellow(alg)} copies={bold(r['copies'])} "
              f"@{dim(va)}")
        print(f"    {exp_colored}")
        print(f"    claim names: {dim(sorted(c))}")
        if args.show_token:
            print(f"    token: {dim(r['token'])}")
        print()

    opaque_recs = []
    if not args.no_opaque:
        if args.file:
            oregions = read_file(args.file)
        else:
            oregions = reader(args.pid)
        opaque_recs, _ = scan_opaque(oregions)
        if args.filter:
            s = args.filter
            opaque_recs = [r for r in opaque_recs if s in r['token'] or s in r['type']]
        opaque_recs.sort(key=lambda r: -r['copies'])

        TYPE_LABELS = {
            'anthropic_access':  'Access Token',
            'anthropic_refresh': 'Refresh Token',
            'anthropic_api':     'API Key',
            'bearer_generic':    'Bearer Token',
        }

        hdr2 = bold(f'=== Opaque / API Tokens ===')
        print(f'\n{hdr2}')
        print(f'{bold(str(len(opaque_recs)))} opaque token(s)\n')
        for i, r in enumerate(opaque_recs, 1):
            masked = r['token'][:16] + '...' + r['token'][-6:]
            colorize = TYPE_COLORS.get(r['type'], dim)
            label = TYPE_LABELS.get(r['type'], r['type'])
            va = f'0x{r["vaddr"]:x}'
            print(f"{bold(f'#{i}')}  {colorize(label)}  "
                  f"copies={bold(r['copies'])}  @{dim(va)}")
            if args.show_token:
                print(f"    token: {colorize(r['token'])}")
            else:
                print(f"    token: {colorize(masked)}")
            print()
    else:
        print()

    if args.json:
        all_recs = {'jwt': recs, 'opaque': opaque_recs} if not args.no_opaque else recs
        fd = os.open(args.json, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(all_recs, f, indent=2)
        print(f'wrote records to {args.json} (0600)')


if __name__ == '__main__':
    main()
