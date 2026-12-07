"""Regression tests for LIEF-backed binary analysis on real binaries.

Expected values were cross-checked with llvm-objdump, nm, otool and
codesign so a LIEF upgrade that changes parser semantics fails here.
"""
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from unittest import mock, skipIf

from mobsf.StaticAnalyzer.views.common.binary import lib_analysis
from mobsf.StaticAnalyzer.views.common.binary.elf import (
    ELFChecksec,
    FULL_RELRO,
)
from mobsf.StaticAnalyzer.views.common.binary.macho import MachOChecksec
from mobsf.StaticAnalyzer.views.ios.binary_analysis import get_bin_info
from mobsf.StaticAnalyzer.views.ios.entitlements import (
    extract_macho_entitlements,
)

from django.conf import settings
from django.test import SimpleTestCase, override_settings

TEST_FILES = Path(settings.BASE_DIR) / 'StaticAnalyzer' / 'test_files'
ANDROID_SO = TEST_FILES / 'android.so'
MACHO_DYLIB = TEST_FILES / 'macho.dylib'
IOS_BIN = 'Payload/helloworld.app/helloworld'
LC_ENCRYPTION_INFO = (0x21, 0x2C)
LC_SYMTAB = 0x2


def _thin_macho_load_commands(data):
    """Yield (offset, cmd) for each load command of a thin Mach-O."""
    magic = struct.unpack_from('<I', data, 0)[0]
    offset = 32 if magic == 0xfeedfacf else 28
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, offset)
        yield offset, cmd
        offset += size


class LiefBinaryRegressionTests(SimpleTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tmp = Path(tempfile.mkdtemp())
        with zipfile.ZipFile(TEST_FILES / 'ios.ipa') as zipf:
            zipf.extract(IOS_BIN, cls.tmp)
        cls.ios_bin = cls.tmp / IOS_BIN

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)
        super().tearDownClass()

    def test_elf_shared_object_hardening(self):
        # #1694/#1676 PIE vs DSO, #621 canary, #1874/#1943 RELRO flags
        elf = ELFChecksec(ANDROID_SO, 'android.so')
        self.assertTrue(elf.is_nx())
        self.assertEqual(elf.is_pie(), 'dso')
        self.assertTrue(elf.has_canary())
        self.assertEqual(elf.relro(), FULL_RELRO)
        self.assertFalse(elf.rpath())
        self.assertFalse(elf.runpath())
        self.assertFalse(elf.is_dart())
        self.assertFalse(elf.is_symbols_stripped())
        self.assertTrue(elf.fortify())
        self.assertIn('__stack_chk_fail', elf.get_symbols())
        result = elf.checksec()
        self.assertEqual(result['relocation_readonly']['relro'], FULL_RELRO)

    def test_macho_debug_symbols_real_binaries(self):
        # #2502: Symbol.type vs raw_type semantics across LIEF releases
        self.assertFalse(MachOChecksec(self.ios_bin).is_symbols_stripped())
        self.assertTrue(MachOChecksec(MACHO_DYLIB).is_symbols_stripped())

    def test_ios_executable_properties(self):
        macho = MachOChecksec(self.ios_bin)
        self.assertTrue(macho.has_nx())
        self.assertTrue(macho.has_pie())
        self.assertTrue(macho.has_arc())
        self.assertFalse(macho.has_canary())
        self.assertFalse(macho.has_rpath())
        self.assertTrue(macho.has_code_signature())
        self.assertFalse(macho.is_encrypted())
        self.assertEqual(get_bin_info(self.ios_bin), {
            'endian': '<', 'bit': '32-bit',
            'arch': 'ARM', 'subarch': 'CPU_SUBTYPE_ARM_V7'})
        entitlements, signer = extract_macho_entitlements(
            self.ios_bin.as_posix())
        self.assertIn('application-identifier', entitlements)
        self.assertIn('get-task-allow', entitlements)
        self.assertIn('M8ZCXDJQW4', signer)

    def test_macho_library_versions(self):
        libs = MachOChecksec(MACHO_DYLIB).get_libraries()
        self.assertIn(
            '@rpath/libswiftAccelerate.dylib (compatibility version: '
            '1.0.0, current version: 1001.0.82)', libs)

    def test_encrypted_macho(self):
        data = bytearray(self.ios_bin.read_bytes())
        patched = 0
        for offset, cmd in _thin_macho_load_commands(data):
            if cmd in LC_ENCRYPTION_INFO:
                struct.pack_into('<I', data, offset + 16, 1)
                patched += 1
        self.assertEqual(patched, 1)
        encrypted = self.tmp / 'encrypted'
        encrypted.write_bytes(data)
        self.assertTrue(MachOChecksec(encrypted).is_encrypted())

    def test_damaged_binaries_do_not_raise(self):
        # #1858: unparsable libraries must not abort analysis
        junk = self.tmp / 'junk'
        junk.write_bytes(b'\0' * 64 + b'not a binary')
        trunc_elf = self.tmp / 'trunc.so'
        trunc_elf.write_bytes(ANDROID_SO.read_bytes()[:200])
        trunc_macho = self.tmp / 'trunc'
        trunc_macho.write_bytes(MACHO_DYLIB.read_bytes()[:300])
        self.assertFalse(ELFChecksec(junk, 'junk').checksec())
        self.assertIsInstance(
            ELFChecksec(trunc_elf, 'trunc.so').checksec(), dict)
        self.assertFalse(MachOChecksec(junk).checksec())
        self.assertFalse(MachOChecksec(trunc_macho).checksec())

    def test_bad_dylib_does_not_skip_remaining_libraries(self):
        checksum = 'a' * 32
        src = self.tmp / checksum
        src.mkdir()
        (src / 'a_truncated.dylib').write_bytes(
            MACHO_DYLIB.read_bytes()[:300])
        shutil.copy(MACHO_DYLIB, src / 'b_good.dylib')
        with override_settings(UPLD_DIR=str(self.tmp)), \
                mock.patch.object(lib_analysis, 'append_scan_status'):
            res = lib_analysis.library_analysis(checksum, src, 'macho')
        names = [r['name'] for r in res['macho_analysis']]
        self.assertIn('b_good.dylib', names)

    @skipIf(sys.platform == 'win32', 'resource module is POSIX-only')
    def test_oversized_lc_symtab_does_not_allocate(self):
        # GHSA-9xwg-gp5m-gh99: LIEF < 1.0 allocated nsyms * 16 up front
        data = bytearray(self.ios_bin.read_bytes())
        for offset, cmd in _thin_macho_load_commands(data):
            if cmd == LC_SYMTAB:
                struct.pack_into('<I', data, offset + 12, 0x02000000)
                struct.pack_into('<I', data, offset + 16, 0x00FFFFFF)
                break
        poc = self.tmp / 'poc_symtab'
        poc.write_bytes(data)
        code = ('import lief, resource;'
                'lief.logging.disable();'
                'before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss;'
                f'lief.parse({str(poc)!r});'
                'after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss;'
                'print(after - before)')
        out = subprocess.run(
            [sys.executable, '-c', code],
            capture_output=True, text=True, timeout=120, check=True)
        growth = int(out.stdout.strip().splitlines()[-1])
        if sys.platform != 'darwin':
            growth *= 1024
        self.assertLess(growth, 256 * 1024 * 1024)
