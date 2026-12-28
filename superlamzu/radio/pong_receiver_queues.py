"""Shared guards and interrupt masking for PONG CPURAD queue ownership."""


def guard_padding(image, addresses, owner):
    for address in addresses:
        if address.to_bytes(4, "little") in image.data:
            raise ValueError(f"native reference to PONG {owner} padding at {address:#x}")


def lock(reg):
    return [f".hword 0xf3ef,0x8{reg}10", "cpsid i"]


def unlock(reg):
    return f".hword 0xf38{reg},0x8810"
