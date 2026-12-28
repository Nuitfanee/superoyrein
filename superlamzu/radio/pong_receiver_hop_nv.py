"""PONG CPURAD native MRAM binding for the SUPER dual-slot hop journal."""

import struct

from .receiver_hop_record import SLOT_BYTES, install_journal


BOOT_CALL, BOOT_CALLEE = 0x0E0B208E, 0x0E0B31F8
MRAM_BASE, MRAM_DEVICE, MRAM_API = 0x0E000000, 0x0E0C2A88, 0x0E0C2AC8
NATIVE_READ, NATIVE_WRITE = 0x0E0C15D0, 0x0E0C15F6
NATIVE_COPY, NATIVE_COMPARE, NATIVE_CRC = 0x0E0C2482, 0x0E0C24AC, 0x0E0BCD18
NATIVE_SETTINGS, NATIVE_SHARED = 0x114000, 0x114800
RECORD_OFFSET = 0x114060
SLOT0 = MRAM_BASE + RECORD_OFFSET
RECORD_BYTES = 2 * SLOT_BYTES

_GUARDS = {
    BOOT_CALL: bytes.fromhex("01f0b3f8224bd3f80024012a"),
    # The 96-byte radio and 16-byte shared settings are independent owners.
    BOOT_CALLEE: bytes.fromhex(
        "70b5fff74dff184d184cab6822461e684ff48a1160232846b0472388602b08d100221421204609f07bfd"
        "b4f85060864201d0fff77fff0e4cab6822461d680d4910230948a84723882546102b07d1002201212046"
        "09f064fda688864203d0064b0fcb85e80f0070bd"),
    0x0E0B2F1C: bytes.fromhex("30b4134604460448826855680a46ac46214630bc604700bf"),
    0x0E0B2F50: bytes.fromhex("258009f0e1fea4f8500086f31188bff36f8f4ff48a102a462146fff7d7ff"),
    0x0E0B2FC2: bytes.fromhex("0b482a462146fff7a8ff094bd3e8ef1f21f0"),
    0x0E0B2FEC: struct.pack("<3I", 0x23004EF0, NATIVE_SHARED, 0x23006284),
    0x0E0B302A: bytes.fromhex("102221460448fff774fffff74cfff04e0023802c"),
    0x0E0B3260: struct.pack("<4I", MRAM_DEVICE, 0x23004F00, 0x23004EF0, NATIVE_SHARED),
    NATIVE_READ: bytes.fromhex("b1f5001f104608b51a4609d2c1f500139a4205d801f1606100f04bff002008bd6ff01500fbe7"),
    NATIVE_WRITE: bytes.fromhex(
        "0846b0f5001f114610b51a4610d2c0f500139a420cd800f1606042ea000414f00f0405d1"
        "00f032ffbff35f8f204610bd6ff01500"),
    NATIVE_COPY: bytes.fromhex("0a44431e914200d1704710b511f8014b914203f8014ff9d110bd"),
    NATIVE_COMPARE: bytes.fromhex("0139024410b5904201d1002005e0037811f8014fa34201d0181b10bd0130f2e7"),
    NATIVE_CRC: bytes.fromhex(
        "03462ab110881a4619448a4203d170474ff6ff70f7e743ba12f8010b9bb25840c0f30313"
        "434083ea0333580100f4ff509bb25840"),
    MRAM_DEVICE + 8: struct.pack("<I", MRAM_API),
    MRAM_API: struct.pack("<2I", NATIVE_READ | 1, NATIVE_WRITE | 1),
}


def install(builder, *, validate):
    for address, expected in _GUARDS.items():
        if any(builder.image.mem.get(address + i) != value for i, value in enumerate(expected)):
            raise ValueError(f"PONG receiver MRAM preimage changed at {address:#x}")
    builder.check_mram_record(RECORD_OFFSET, RECORD_BYTES)
    # Only the two fixed-size slots enter the PONG flash vtable.
    read = builder.code("pong_channels_mram_read", [
        "movs r2,#0", "cmp r0,#1", "bhi invalid", "mov ip,r1",
        f"ldr r1,={RECORD_OFFSET:#x}", "add.w r1,r1,r0,lsl #4",
        f"ldr r0,={MRAM_DEVICE:#x}", "ldr r3,[r0,#8]", "ldr r3,[r3,r2]",
        "mov r2,ip", "mov ip,r3", f"movs r3,#{SLOT_BYTES}", "bx ip",
        "invalid:", "movs r0,#6", "bx lr", ".ltorg",
    ])
    write = builder.code("pong_channels_mram_write", ["movs r2,#4", f"b.w #{read + 2:#x}"])
    return install_journal(builder, read, write, slot0=SLOT0, validate=validate,
                           crc16=NATIVE_CRC, memcpy=NATIVE_COPY, memcmp=NATIVE_COMPARE)
