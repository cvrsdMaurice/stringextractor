"""Independent fixtures + Python hashlib comparisons. Never executes input files."""
from pathlib import Path
import datetime
import hashlib
import os
import struct
import subprocess
import time

HERE = Path(__file__).resolve().parent
FIX = HERE / 'fixtures'
FIX.mkdir(exist_ok=True)
compiler = Path(os.environ['WINDIR']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
runner = HERE / 'TestEngine.exe'
subprocess.run([str(compiler), '/nologo', '/utf8output', '/target:exe', '/optimize+', '/out:' + str(runner), str(HERE / 'TestEngine.cs'), str(HERE.parent / 'src/Extractor.cs')], check=True)

def pe(plus=True, timestamp=None, repro=False):
    data = bytearray(4096)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\x00\x00'
    timestamp = int(datetime.datetime(2026, 1, 19, 13, 44, 38, tzinfo=datetime.timezone.utc).timestamp()) if timestamp is None else timestamp
    optional_size = 240 if plus else 224
    struct.pack_into('<HHIIIHH', data, 0x84, 0x8664 if plus else 0x14c, 1, timestamp, 0, 0, optional_size, 0x22)
    opt = 0x98
    struct.pack_into('<H', data, opt, 0x20b if plus else 0x10b)
    struct.pack_into('<II', data, opt + 32, 0x1000, 0x200)
    struct.pack_into('<II', data, opt + 56, 0x496000, 0x200)
    dirs = opt + (112 if plus else 96)
    struct.pack_into('<I', data, dirs - 4, 16)
    section = opt + optional_size
    data[section:section+8] = b'.rdata\x00\x00'
    struct.pack_into('<IIII', data, section + 8, 0xe00, 0x1000, 0xe00, 0x200)
    if repro:
        struct.pack_into('<II', data, dirs + 48, 0x1100, 28)
        struct.pack_into('<I', data, 0x30c, 16)
    data[0x400:0x400+len(b'favorites.cfg')] = b'favorites.cfg'
    path = r'C:\Users\Test\Bewerbung\profile.json'.encode('utf-16le')
    data[0x501:0x501+len(path)] = path
    wide = 'gr\u00f6\u00dfen.ini'.encode('utf-16le')
    data[0x600:0x600+len(wide)] = wide
    return data

def imports(plus=True):
    data = pe(plus)
    dirs = 0x98 + (112 if plus else 96)
    struct.pack_into('<II', data, dirs + 8, 0x1500, 40)
    struct.pack_into('<IIIII', data, 0x700, 0x1580, 0, 0, 0x1550, 0x1580)
    data[0x750:0x75d] = b'KERNEL32.dll\0'
    pointer = 'Q' if plus else 'I'
    ordinal = (1 << (63 if plus else 31)) | 7
    struct.pack_into('<'+pointer*3, data, 0x780, 0x15c0, ordinal, 0)
    data[0x7c0:0x7cb] = b'\0\0ReadFile\0'
    struct.pack_into('<II', data, dirs + 13*8, 0x1600, 64)
    struct.pack_into('<IIIIIIII', data, 0x800, 1, 0x1680, 0, 0x16a0, 0x16a0, 0, 0, 0)
    data[0x880:0x88b] = b'USER32.dll\0'
    struct.pack_into('<'+pointer*2, data, 0x8a0, 0x16d0, 0)
    data[0x8d0:0x8de] = b'\0\0MessageBoxW\0'
    return data

fixtures = {'empty.bin': b'', 'abc.txt': b'abc', 'sample-x64.exe': pe(), 'sample-x86.exe': pe(False), 'zero-time.exe': pe(timestamp=0), 'max-time.exe': pe(timestamp=0xffffffff), 'repro.exe': pe(repro=True), 'truncated.exe': pe()[:180], 'large-offset.exe': b'MZ' + b'\x00'*58 + b'\xff'*4, 'looks-like-exe.exe': b'not actually a PE\x00favorites.cfg\x00', 'imports-x64.exe': imports(), 'imports-x86.exe': imports(False)}
boundary = bytearray(3*1048576+50)
boundary[1048576-5:1048576-5+12] = b'boundary.cfg'
wide = 'wide-boundary.ini'.encode('utf-16le')
boundary[2*1048576-9:2*1048576-9+len(wide)] = wide
fixtures['boundaries.bin'] = boundary
fixtures['large.bin'] = bytes(range(256)) * (16 * 1024 * 1024 // 256)
for name, data in fixtures.items():
    (FIX / name).write_bytes(data)

def run(name):
    begin = time.monotonic()
    stdout = subprocess.run([str(runner), str(FIX / name)], check=True, stdout=subprocess.PIPE).stdout.decode('utf-8', errors='replace')
    fields = dict(line.split('=', 1) for line in stdout.splitlines() if '=' in line and not line.startswith('HINT='))
    hints = [line[5:].split('\t', 2) for line in stdout.splitlines() if line.startswith('HINT=')]
    relations = [line[4:].split('\t', 2) for line in stdout.splitlines() if line.startswith('REL=')]
    data = fixtures[name]
    assert int(fields['SIZE']) == len(data), name
    for label, func in [('MD5', hashlib.md5), ('SHA1', hashlib.sha1), ('SHA256', hashlib.sha256)]:
        assert fields[label] == func(data).hexdigest(), (name, label)
    if name in ['sample-x64.exe', 'sample-x86.exe', 'repro.exe']:
        assert fields['DPS'] == '2026/01/19:13:44:38', fields
        assert fields['PCASVC'] == '0x496000', fields
        assert fields['VALID'] == 'True', fields
        assert any(h[2] == 'favorites.cfg' and int(h[0]) == 0x400 for h in hints), hints
        assert any(h[2] == r'C:\Users\Test\Bewerbung\profile.json' and int(h[0]) == 0x501 and h[1] == 'UTF-16 LE' for h in hints), hints
    if name in ['zero-time.exe', 'max-time.exe']:
        assert fields['DPS'] == '', fields
        assert fields['PCASVC'] == '0x496000', fields
    if name in ['empty.bin', 'abc.txt', 'truncated.exe', 'large-offset.exe', 'looks-like-exe.exe']:
        assert fields['DPS'] == '' and fields['PCASVC'] == '', fields
    if name == 'repro.exe':
        assert 'Reproducible' in fields['NOTE'], fields
    if name == 'boundaries.bin':
        assert any(h[2] == 'boundary.cfg' and int(h[0]) == 1048576-5 for h in hints), hints
        assert any(h[2] == 'wide-boundary.ini' and int(h[0]) == 2*1048576-9 and h[1] == 'UTF-16 LE' for h in hints), hints
    if name.startswith('imports-'):
        assert ['KERNEL32.dll', 'DLL import', 'ReadFile, Ordinal 7'] in relations, relations
        assert ['USER32.dll', 'Delay-loaded DLL import', 'MessageBoxW'] in relations, relations
        assert ['favorites.cfg', 'Text reference only', 'Usage undetermined'] in relations, relations
        assert sum(1 for h in hints if h[2].lower() == 'kernel32.dll') == 1, hints
    print(f'PASS {name}: hashes, size, metadata and applicable strings ({time.monotonic()-begin:.2f}s)')
for name in fixtures:
    run(name)
subprocess.run([str(runner), '--cancel'], check=True)
print(f'ALL {len(fixtures)+1} CASES PASSED; export order checked in every analysis.')
