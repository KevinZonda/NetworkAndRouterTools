from __future__ import annotations

import gzip
import hashlib
import hmac
from pathlib import Path
import struct
import xml.etree.ElementTree as ET

from Crypto.Cipher import AES


INPUT_PATH = Path("hw_ctree.xml")
GZIP_OUTPUT_PATH = Path("hw_ctree.decrypted.gz")
XML_OUTPUT_PATH = Path("hw_ctree.decrypted.xml")
PASSPHRASE = b"hex:13395537D2730554A176799F6D56A239"


def make_huawei_crc_table() -> tuple[int, ...]:
    table = []
    for index in range(256):
        crc = index << 24
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF
        table.append(crc)
    return tuple(table)


HUAWEI_CRC_TABLE = make_huawei_crc_table()


def huawei_crc(data: bytes) -> int:
    crc = 0
    for chunk_start in range(0, len(data), 1024):
        for value in data[chunk_start : chunk_start + 1024]:
            crc = (
                value
                | ((crc << 8) & 0xFFFFFFFF)
            ) ^ HUAWEI_CRC_TABLE[crc >> 24]
        for _ in range(4):
            crc = HUAWEI_CRC_TABLE[crc >> 24] ^ (
                (crc << 8) & 0xFFFFFFFF
            )
    return crc & 0xFFFFFFFF


def derive_key(iv: bytes) -> bytes:
    digest = iv + bytes(16)
    for _ in range(8192):
        digest = hashlib.sha256(digest + PASSPHRASE).digest()
    return digest


def decrypt_aescrypt2(export_data: bytes) -> bytes:
    if len(export_data) < 8 + 16 + 16 + 32:
        raise ValueError("input is too short")

    outer_header = export_data[:8]
    container = export_data[8:]
    version, expected_crc = struct.unpack("<II", outer_header)
    if version != 1:
        raise ValueError(f"unsupported Huawei outer-header version: {version}")
    actual_crc = huawei_crc(container)
    if actual_crc != expected_crc:
        raise ValueError(
            "Huawei outer CRC verification failed: "
            f"stored={expected_crc:08X}, calculated={actual_crc:08X}"
        )
    if len(container) % AES.block_size:
        raise ValueError("data after the 8-byte Huawei header is not block-aligned")

    iv = container[:16]
    ciphertext = container[16:-32]
    expected_hmac = container[-32:]
    if not ciphertext or len(ciphertext) % AES.block_size:
        raise ValueError("ciphertext is empty or not block-aligned")

    key = derive_key(iv)
    actual_hmac = hmac.new(key, ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_hmac, expected_hmac):
        raise ValueError("HMAC verification failed; format or passphrase is wrong")

    padded_plaintext = AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)
    final_size = iv[-1] & 0x0F
    if final_size:
        return padded_plaintext[: -(AES.block_size - final_size)]
    return padded_plaintext


def parse_router_xml(xml_data: bytes) -> tuple[ET.Element, str]:
    try:
        return ET.fromstring(xml_data), "UTF-8/ASCII"
    except ET.ParseError as utf8_error:
        try:
            decoded = xml_data.decode("gb18030")
            return ET.fromstring(decoded), "GB18030"
        except (UnicodeDecodeError, ET.ParseError):
            raise utf8_error


def main() -> None:
    source = INPUT_PATH.read_bytes()
    decrypted_gzip = decrypt_aescrypt2(source)
    if not decrypted_gzip.startswith(b"\x1f\x8b"):
        raise ValueError("HMAC passed, but decrypted data is not gzip")

    xml_data = gzip.decompress(decrypted_gzip)
    root, xml_encoding = parse_router_xml(xml_data)

    GZIP_OUTPUT_PATH.write_bytes(decrypted_gzip)
    XML_OUTPUT_PATH.write_bytes(xml_data)

    print("Huawei outer CRC: OK")
    print("HMAC: OK")
    print("gzip: OK")
    print(f"XML: OK (encoding={xml_encoding}, root={root.tag!r})")
    print(f"Wrote: {GZIP_OUTPUT_PATH} ({len(decrypted_gzip)} bytes)")
    print(f"Wrote: {XML_OUTPUT_PATH} ({len(xml_data)} bytes)")


if __name__ == "__main__":
    main()
