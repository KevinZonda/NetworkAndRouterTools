from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
from pathlib import Path
import secrets
import struct
import xml.etree.ElementTree as ET
import zlib

from Crypto.Cipher import AES


PASSPHRASE = b"hex:13395537D2730554A176799F6D56A239"
HUAWEI_HEADER_SIZE = 8
HMAC_SIZE = 32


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
    """Reproduce XmlFile::get_crc(), including its per-1024-byte augmentation."""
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


def decrypt_container(export_data: bytes) -> tuple[bytes, bytes, bytes]:
    if len(export_data) < HUAWEI_HEADER_SIZE + 16 + 16 + HMAC_SIZE:
        raise ValueError("reference export is too short")

    outer_header = export_data[:HUAWEI_HEADER_SIZE]
    container = export_data[HUAWEI_HEADER_SIZE:]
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
        raise ValueError("reference container is not block-aligned")

    iv = container[:AES.block_size]
    ciphertext = container[AES.block_size:-HMAC_SIZE]
    expected_hmac = container[-HMAC_SIZE:]
    if not ciphertext or len(ciphertext) % AES.block_size:
        raise ValueError("reference ciphertext is empty or not block-aligned")

    key = derive_key(iv)
    actual_hmac = hmac.new(key, ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_hmac, expected_hmac):
        raise ValueError("reference HMAC verification failed")

    padded_plaintext = AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)
    final_size = iv[-1] & 0x0F
    if final_size:
        plaintext = padded_plaintext[: -(AES.block_size - final_size)]
    else:
        plaintext = padded_plaintext
    return outer_header, iv, padded_plaintext


def encrypt_container(
    plaintext: bytes,
    *,
    version: int = 1,
    iv: bytes | None = None,
    padding_tail: bytes | None = None,
) -> bytes:
    if version != 1:
        raise ValueError(f"unsupported Huawei outer-header version: {version}")

    final_size = len(plaintext) % AES.block_size
    if iv is None:
        iv_buffer = bytearray(secrets.token_bytes(AES.block_size))
    else:
        if len(iv) != AES.block_size:
            raise ValueError("IV must be exactly 16 bytes")
        iv_buffer = bytearray(iv)
    iv_buffer[-1] = (iv_buffer[-1] & 0xF0) | final_size
    final_iv = bytes(iv_buffer)

    padding_size = (-len(plaintext)) % AES.block_size
    if padding_tail is None:
        padding_tail = bytes(padding_size)
    if len(padding_tail) != padding_size:
        raise ValueError(
            f"padding tail must be exactly {padding_size} bytes, got {len(padding_tail)}"
        )

    key = derive_key(final_iv)
    ciphertext = AES.new(key, AES.MODE_CBC, final_iv).encrypt(plaintext + padding_tail)
    tag = hmac.new(key, ciphertext, hashlib.sha256).digest()
    container = final_iv + ciphertext + tag
    outer_header = struct.pack("<II", version, huawei_crc(container))
    return outer_header + container


def make_compatible_gzip(xml_data: bytes, level: int = 6) -> bytes:
    # Match the original envelope: no filename, mtime=0, XFL=0, Unix OS byte.
    header = b"\x1f\x8b\x08\x00" + bytes(4) + b"\x00\x03"
    compressor = zlib.compressobj(level=level, wbits=-zlib.MAX_WBITS)
    deflate = compressor.compress(xml_data) + compressor.flush()
    trailer = struct.pack(
        "<II", zlib.crc32(xml_data) & 0xFFFFFFFF, len(xml_data) & 0xFFFFFFFF
    )
    return header + deflate + trailer


def plaintext_from_padded(iv: bytes, padded_plaintext: bytes) -> bytes:
    final_size = iv[-1] & 0x0F
    if final_size:
        return padded_plaintext[: -(AES.block_size - final_size)]
    return padded_plaintext


def validate_xml(xml_data: bytes) -> str:
    try:
        root = ET.fromstring(xml_data)
        return root.tag
    except ET.ParseError as first_error:
        try:
            root = ET.fromstring(xml_data.decode("gb18030"))
            return root.tag
        except (UnicodeDecodeError, ET.ParseError):
            raise first_error


def digest_report(label: str, data: bytes) -> str:
    return (
        f"{label}: {len(data)} bytes, "
        f"SHA1={hashlib.sha1(data).hexdigest().upper()}, "
        f"SHA256={hashlib.sha256(data).hexdigest().upper()}"
    )


def write_new_file(path: Path, data: bytes) -> None:
    if path.exists():
        raise FileExistsError(f"refusing to overwrite existing file: {path}")
    path.write_bytes(data)


def command_roundtrip(args: argparse.Namespace) -> None:
    reference = args.reference.read_bytes()
    source_gzip = args.gzip.read_bytes()
    outer_header, iv, padded_plaintext = decrypt_container(reference)
    reference_plaintext = plaintext_from_padded(iv, padded_plaintext)
    if source_gzip != reference_plaintext:
        raise ValueError("supplied gzip is not the exact plaintext of the reference export")

    padding_tail = padded_plaintext[len(reference_plaintext):]
    version = struct.unpack("<I", outer_header[:4])[0]
    rebuilt = encrypt_container(
        source_gzip,
        version=version,
        iv=iv,
        padding_tail=padding_tail,
    )
    if rebuilt != reference:
        raise ValueError("round-trip mismatch: rebuilt export is not byte-identical")

    write_new_file(args.output, rebuilt)
    print("BYTE-FOR-BYTE ROUND-TRIP: OK")
    print(digest_report("reference", reference))
    print(digest_report("rebuilt", rebuilt))
    print(f"outer header regenerated: {rebuilt[:8].hex().upper()}")
    print(f"wrote: {args.output}")


def command_encrypt(args: argparse.Namespace) -> None:
    reference = args.reference.read_bytes()
    xml_data = args.xml.read_bytes()
    root_tag = validate_xml(xml_data)
    outer_header, _, _ = decrypt_container(reference)
    version = struct.unpack("<I", outer_header[:4])[0]

    gzip_data = make_compatible_gzip(xml_data, level=args.level)
    encrypted = encrypt_container(gzip_data, version=version)

    # Verify every layer of the newly generated export before writing it.
    verified_header, verified_iv, verified_padded = decrypt_container(encrypted)
    verified_gzip = plaintext_from_padded(verified_iv, verified_padded)
    if verified_header[:4] != outer_header[:4] or verified_gzip != gzip_data:
        raise ValueError("internal AES/HMAC round-trip verification failed")
    verified_xml = gzip.decompress(verified_gzip)
    if verified_xml != xml_data:
        raise ValueError("internal gzip/XML round-trip verification failed")

    write_new_file(args.output, encrypted)
    print("AES-CBC/HMAC/gzip/XML ROUND-TRIP: OK")
    print(f"XML root: {root_tag}")
    print(digest_report("source XML", xml_data))
    print(digest_report("encrypted export", encrypted))
    print(f"outer header regenerated: {verified_header.hex().upper()}")
    print(f"wrote: {args.output}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Rebuild and verify Huawei AESCrypt2 hw_ctree exports."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    roundtrip = subparsers.add_parser(
        "roundtrip", help="re-encrypt known plaintext and require byte identity"
    )
    roundtrip.add_argument("--reference", type=Path, required=True)
    roundtrip.add_argument("--gzip", type=Path, required=True)
    roundtrip.add_argument("--output", type=Path, required=True)
    roundtrip.set_defaults(func=command_roundtrip)

    encrypt = subparsers.add_parser(
        "encrypt", help="gzip and encrypt a modified XML using a reference envelope"
    )
    encrypt.add_argument("--reference", type=Path, required=True)
    encrypt.add_argument("--xml", type=Path, required=True)
    encrypt.add_argument("--output", type=Path, required=True)
    encrypt.add_argument("--level", type=int, choices=range(1, 10), default=6)
    encrypt.set_defaults(func=command_encrypt)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
