"""Native CPURAD anchors for PONG_ZERO factory 00.00.04.00."""

from superlamzu.targets.pong_zero_0400 import (
    RECEIVER_CPURAD, RECEIVER_RAM_CODE, RECEIVER_RAM_DATA, receiver_layout as replay_layout,
)


BASE = RECEIVER_CPURAD.base
CODE = RECEIVER_RAM_CODE
DATA = RECEIVER_RAM_DATA
COPIES = ((BASE, 0x23000000, 0x79C), CODE, DATA)

REPORT, PENDING, BOUND = 0x23006390, 0x23007730, 0x230041C8
LOCAL_HOOK, LOCAL_RELEASE = 0x0E0B2550, 0x0E0B2522
CONFIG_THREAD, WORKER_END = 0x0E0B24D0, 0x0E0B253C
HID_INSTANCE, HID_SET, HID_GET = 0x230029A4, 0x0E0B28CC, 0x0E0B28FC
FEATURE_SEM, QUEUE_WAKE, QUEUE_WAIT = 0x23003F64, 0x0E0BB2B8, 0x0E0BB320
RELAY_HOOK, RADIO_ENQUEUE, COPY = 0x0E0B24FA, 0x0E0C2710, 0x0E0C25CC
RADIO_STATE, STAGE, RX_PID, TX_SEQ = 0x230064A8, 0x230079AA, 0x230079F2, 0x230079F1
RADIO_INIT, RX_GATE, RX_CONTINUE = 0x0E0BCC72, 0x0E0C4F42, 0x0E0C4F52
RADIO_VECTOR, SLOT_VECTOR, EGU_VECTOR = 0x0E0B4014, 0x0E0B4048, 0x0E0B51D0
COLD_CLEAR, RADIO_QUEUE_INIT = 0x0E0BAD28, 0x0E0B4290

USB_QUEUE, RADIO_QUEUE = 0x23005478, 0x23006654
QUEUE_STRIDE, QUEUE_HEADER, QUEUE_DEPTH, QUEUE_RECORD = 640, 12, 25, 25
CHANNEL_PADS = tuple(USB_QUEUE + q * QUEUE_STRIDE + i for q in (1, 2, 4) for i in (6, 7))


def runtime(address):
    for flash, ram, length in COPIES:
        if flash <= address < flash + length:
            return ram + address - flash
    return address


def flash_source(address):
    for flash, ram, length in COPIES:
        if ram <= address < ram + length:
            return flash + address - ram
    return address


def guard(image, sites, label):
    for address, raw in sites.items():
        if any(image.mem.get(address + index) != value for index, value in enumerate(raw)):
            raise ValueError(f"PONG .04.00 receiver {label} preimage changed at {address:#x}")


def lock(reg):
    return [f".hword 0xf3ef,0x8{reg}10", "cpsid i"]


def unlock(reg):
    return f".hword 0xf38{reg},0x8810"
