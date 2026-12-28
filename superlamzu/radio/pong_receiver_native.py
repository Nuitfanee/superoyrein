"""CPURAD 00.00.04.11 mailbox, RX queue and startup overlays."""

from superlamzu.platforms.emulation import MemoryLayout


THREAD, WORKER_END, LOCAL_REPLY = 0x0E0B26DC, 0x0E0B275C, 0x0E0B273A
HID_SET, HID_GET, WAKE, WAIT = 0x0E0B2AD8, 0x0E0B2B08, 0x0E0BB490, 0x0E0BB4F8
REPORT, PENDING, SHADOW, HID_INSTANCE = 0x23006238, 0x230081B0, 0x230081B1, 0x23003624
BOUND = 0x23004F48
COLD_CLEAR = 0x0E0BAF00
COPY, RADIO_ENQUEUE = 0x0E0C2482, 0x0E0C25C8
RADIO_STATE, RADIO_QUEUE_INIT, RADIO_INIT = 0x2300632C, 0x0E0B459C, 0x0E0BCD5C
RADIO_QUEUE1 = 0x23006748
ACK_BUILD, ACK_RETIRE, ACK_DMA = 0x0E0C4A08, 0x0E0C608C, 0x23006475
RX_RING, RX_DECODER, RX_POP = 0x230084C2, 0x0E0C4778, 0x0E0C54BC
RX_DEPTH, RX_RECORD_BYTES = 32, 11
RX_PID, TX_SEQ = 0x2300862C, 0x2300862B
RX_GATE, RX_ACK_ONLY, RX_CHECK_QUEUE = 0x0E0C5B04, 0x0E0C5B16, 0x0E0C5DB8
RX_IRQ_END = 0x0E0C5C08
USB_MOTION_RING, USB_RING_INIT, USB_BLOCKED = 0x230077DB, 0x0E0B2230, 0x2300628C
USB_APP_STATE, USB_WAKE_REQUEST = 0x230081F3, 0x0E0B1D48
USB_WAKE_LATCH = 0x23006288
RX_EGU_TASK, RX_EGU_DECODE_CB = 0x53025000, 0x0E0B3E08

RUNTIME_COPIES = (
    (0x0E0B1000, 0x23000000, 0x79C),
    (0x0E0C36BC, 0x230007A0, 0x2B40),
    (0x0E0C61FC, 0x230032E0, 0x1C08),
)


def receiver_runtime(address):
    source, destination, length = RUNTIME_COPIES[1]
    if not source <= address < source + length:
        raise ValueError(f"{address:#x} is outside CPURAD executable overlay")
    return destination + address - source


def replay_layout():
    return MemoryLayout(((0x23000000, 0x30000),), 0x23020000, 0x2302F000, RUNTIME_COPIES)


def replay_atomics(cpu, *, receive=False):
    from superlamzu.builds.common import assemble
    from superlamzu.inputs.button_resync_checks import _atomics

    _atomics(cpu, [(0x0E0B3E80, 0x0E0B3E88)])
    if receive:
        # Equivalent encodings for uninterrupted native code in Unicorn.
        for flash, before, replacement in (
            (0x0E0C54D8, "d1e88f3f", "ldrb.w r3,[r1]"),
            (0x0E0C5506, "c5e8c13f", "strexb r1,r3,[r5]"),
            (0x0E0C5BAC, "d5e88f5f", "ldrb.w r5,[r5]"),
            (0x0E0C5BE2, "c0e88f5f", "strb.w r5,[r0]"),
            (0x0E0C5DBE, "d2e88f2f", "ldrb.w r2,[r2]"),
        ):
            address = receiver_runtime(flash)
            raw = bytes.fromhex(before)
            if bytes(cpu.uc.mem_read(address, len(raw))) != raw:
                raise ValueError(f"PONG CPURAD replay atomic changed at {flash:#x}")
            cpu.uc.mem_write(address, assemble(replacement, address))
        acquire = 0x0E0BCC1A
        if bytes(cpu.uc.mem_read(acquire, 4)) != bytes.fromhex("d0e8af0f"):
            raise ValueError(f"PONG CPURAD replay atomic changed at {acquire:#x}")
        cpu.uc.mem_write(acquire, assemble("ldr.w r0,[r0]", acquire))


def guard(image, preimages, description):
    for address, raw in preimages.items():
        if any(image.mem.get(address + i) != value for i, value in enumerate(raw)):
            raise ValueError(f"PONG CPURAD {description} preimage changed at {address:#x}")
