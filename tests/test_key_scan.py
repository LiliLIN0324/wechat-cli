"""keys/common 内存扫描的回归测试。

重点覆盖 WCDB 4.1+ XOR 混淆形态的 `x'<key><salt>'` 识别，
以及 verify_enc_key 的构造/验证往返一致性。直接运行：
    python tests\test_key_scan.py
"""

import hashlib
import hmac
import random
import re
import struct
import unittest

from wechat_cli.keys.common import (
    PAGE_SZ,
    SALT_SZ,
    WCDB_XOR_MASK,
    XHEX_PATTERN_LEN,
    scan_memory_for_keys,
    scan_xor_xhex,
    verify_enc_key,
)

HEX_RE = re.compile(b"x'([0-9a-fA-F]{64,192})'")


def xor_encode(plain):
    return bytes(b ^ WCDB_XOR_MASK[i % 32] for i, b in enumerate(plain))


def make_db_page(enc_key, salt=None):
    """按 verify_enc_key 的算法构造一个能通过校验的加密页。"""
    if salt is None:
        salt = bytes(range(SALT_SZ))
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=32)
    page = bytearray(PAGE_SZ)
    page[:SALT_SZ] = salt
    hmac_data = bytes(page[SALT_SZ: PAGE_SZ - 80 + 16])
    hm = hmac.new(mac_key, hmac_data, hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    page[PAGE_SZ - 64:] = hm.digest()
    return bytes(page)


class ScanXorXhexTest(unittest.TestCase):

    def test_finds_xor_obfuscated_pattern(self):
        key = "0123456789abcdef" * 4
        salt = "fedcba9876543210" * 2
        buf = b"\x7a" * 17 + xor_encode(f"x'{key}{salt}'".encode()) + b"\xff" * 19
        self.assertEqual(scan_xor_xhex(buf), [(key + salt, 17)])

    def test_accepts_uppercase_hex(self):
        key = ("A1B2C3D4E5F60718" * 4)
        salt = ("89ABCDEF01234567" * 2)
        buf = xor_encode(f"x'{key}{salt}'".encode())
        self.assertEqual(scan_xor_xhex(buf), [(key + salt, 0)])

    def test_rejects_invalid_hex_char(self):
        good = f"x'{'ab' * 32}{'cd' * 16}'"
        bad = good[:10] + "g" + good[11:]
        self.assertEqual(scan_xor_xhex(xor_encode(bad.encode())), [])

    def test_rejects_invalid_suffix(self):
        good = f"x'{'ab' * 32}{'cd' * 16}'"
        bad = good[:-1] + '"'
        self.assertEqual(scan_xor_xhex(xor_encode(bad.encode())), [])

    def test_plaintext_form_is_not_xor_match(self):
        plain = f"x'{'ab' * 32}{'cd' * 16}'".encode()
        self.assertEqual(scan_xor_xhex(b"\x00" * 5 + plain + b"\x00" * 5), [])

    def test_random_buffer_has_no_match(self):
        rng = random.Random(42)
        buf = bytes(rng.randrange(256) for _ in range(65536))
        self.assertEqual(scan_xor_xhex(buf), [])

    def test_truncated_window_ignored(self):
        key_salt = xor_encode(f"x'{'ab' * 32}{'cd' * 16}'".encode())
        self.assertEqual(scan_xor_xhex(key_salt[:-1]), [])


class VerifyEncKeyTest(unittest.TestCase):

    def test_roundtrip_accepts_right_key_rejects_wrong(self):
        enc_key = bytes(range(32))
        page1 = make_db_page(enc_key)
        self.assertTrue(verify_enc_key(enc_key, page1))
        wrong = bytes(32)
        self.assertFalse(verify_enc_key(wrong, page1))


class ScanMemoryForKeysTest(unittest.TestCase):

    def test_finds_xor_key_and_fills_key_map(self):
        enc_key = bytes(range(32))
        page1 = make_db_page(enc_key)
        salt_hex = page1[:SALT_SZ].hex()
        db_files = [("message/message_0.db", "message_0.db", PAGE_SZ, salt_hex, page1)]
        salt_to_dbs = {salt_hex: ["message/message_0.db"]}
        key_map = {}
        remaining = {salt_hex}

        key_hex = enc_key.hex()
        buf = b"\x11" * 33 + xor_encode(f"x'{key_hex}{salt_hex}'".encode())
        matches = scan_memory_for_keys(
            buf, HEX_RE, db_files, salt_to_dbs, key_map, remaining,
            0x7FF000000000, 1234, lambda *_: None,
        )

        self.assertEqual(key_map, {salt_hex: key_hex})
        self.assertEqual(remaining, set())
        self.assertGreaterEqual(matches, 1)

    def test_still_finds_plaintext_key(self):
        enc_key = bytes(range(32))
        page1 = make_db_page(enc_key)
        salt_hex = page1[:SALT_SZ].hex()
        db_files = [("contact/contact.db", "contact.db", PAGE_SZ, salt_hex, page1)]
        salt_to_dbs = {salt_hex: ["contact/contact.db"]}
        key_map = {}
        remaining = {salt_hex}

        key_hex = enc_key.hex()
        buf = f"PRAGMA key = x'{key_hex}{salt_hex}';".encode()
        scan_memory_for_keys(
            buf, HEX_RE, db_files, salt_to_dbs, key_map, remaining,
            0, 1, lambda *_: None,
        )
        self.assertEqual(key_map, {salt_hex: key_hex})

    def test_wrong_key_not_accepted(self):
        enc_key = bytes(range(32))
        page1 = make_db_page(enc_key)
        salt_hex = page1[:SALT_SZ].hex()
        db_files = [("message/message_0.db", "message_0.db", PAGE_SZ, salt_hex, page1)]
        salt_to_dbs = {salt_hex: ["message/message_0.db"]}
        key_map = {}
        remaining = {salt_hex}

        fake = bytes([0xAA] * 32).hex()
        buf = xor_encode(f"x'{fake}{salt_hex}'".encode())
        scan_memory_for_keys(
            buf, HEX_RE, db_files, salt_to_dbs, key_map, remaining,
            0, 1, lambda *_: None,
        )
        self.assertEqual(key_map, {})
        self.assertEqual(remaining, {salt_hex})


if __name__ == "__main__":
    unittest.main()
