"""PONG CPURAD facts for the shared H20 numbered OTA transport."""

from superlamzu.updates import receiver_ota_bulk

from . import receiver_native as n


# Q5 USB queue length is at +12, payload at +14, with a 25-byte stride.
_FLAG = n.USB_QUEUE + 5 * n.QUEUE_STRIDE + 13
_STRIDE = n.QUEUE_RECORD
_POINTER = _FLAG + _STRIDE
_POINTER_BYTES = 3
PADDING = tuple(_FLAG + index * _STRIDE for index in range(1 + _POINTER_BYTES))
_CHANNEL_SET = n.runtime(0x0E0C4008)
PATCH_SITES = {
    0x0E0B402C: bytes.fromhex("15190023"),
    0x0E0B4060: bytes.fromhex("69230023"),
}
_IRQ_LITERALS = tuple(PATCH_SITES)
HEAP_INIT, HEAP = 0x0E0BAE88, 0x23003E44
HEAP_START, HEAP_END = 0x23011C60, 0x23013C60
ALLOCATE = 0x0E0BC5D0

SPEC = dict(
    radio=0x5302C000, timer=0x53028000, grtc=0x5F99C770,
    timer_init=0x0E0B3B40, radio_init=0x0E0B3BA4, dppi_init=0x0E0B3DD0,
    rf_pages=(0x53022000, 0x5300E000, 0x5302E000, 0x0FFFE000),
    channel_set=_CHANNEL_SET, paired_address=0x23006478,
    link=0x0E0B41A4, link_state=n.RADIO_STATE, link_offset=4,
    allocate=ALLOCATE, release=0x0E0C25BA,
    heap_init=HEAP_INIT, heap=HEAP, heap_start=HEAP_START, heap_end=HEAP_END,
    reset=0x0E0B2108, report=n.REPORT, dispatch=n.LOCAL_HOOK + 4, local_done=n.WORKER_END,
    vector_base=n.BASE, radio_irq=44, slot_irq=40,
    radio_vector=n.RADIO_VECTOR, slot_vector=n.SLOT_VECTOR,
    irq_literals=_IRQ_LITERALS, irq_bodies=(0x23001914, 0x23002368),
    flag=_FLAG, pointer=_POINTER, pointer_stride=_STRIDE, pointer_bytes=_POINTER_BYTES,
    guards={
        0x0E0B2550: bytes.fromhex("a12300e0a3232370"),
        0x0E0B10F0: bytes.fromhex("15400b0e"),
        0x0E0B10E0: bytes.fromhex("49400b0e"),
        0x0E0B4014: bytes.fromhex("684620f007018d4601b5034b00209847bde8014085467047"),
        0x0E0B4048: bytes.fromhex("684620f007018d4601b5034b00209847bde8014085467047"),
        0x0E0B41A4: bytes.fromhex("08b5054b184608f036fd18b118790730c0b208bd0320fce7a8640023"),
        0x0E0B2108: bytes.fromhex("bff34f8f0549064bca6802f4e0621343cb60bff34f8f00bffde700bf00ed00e0"),
        0x0E0B3B40: bytes.fromhex("08b5282001f098fa4ff48072134b0021c3f884212820012201f0a2fa"),
        0x0E0B3BA4: bytes.fromhex("38b52c2001f066fa0023784cc4f82032d4f8203201232361d4f82032"),
        0x0E0B3DD0: bytes.fromhex("70b500f0b7fa4ff000430120124a134dc2f8c8311249c5f80c31124b"),
        0x0E0BAD28: bytes.fromhex("08b50548054a0021121a06f08bffbde8084007f046bc00bf70410023147a0023"),
        0x0E0BCB0A: bytes.fromhex("10b50024e0b20134f5f7c5fa062cf9d110bd"),
        0x0E0C3BAC: bytes.fromhex("2de9f84f0746924699b192b1eff31188602383f31288bff36f8f4ff4207909fb"),
        ALLOCATE: bytes.fromhex("02460021014b024805f0d7bfd7ce0b0e443e0023"),
        0x0E0C25BA: bytes.fromhex("20b1011f50f8040c"),
        _CHANNEL_SET: bytes.fromhex("054bd3f80c2722f00042"),
        **PATCH_SITES,
    },
)


def install(builder):
    """Emit the receiver transport used by the isolated paired replay."""
    # Guard the native ownership geometry of the four bytes before allocating.
    for pad in PADDING:
        if pad.to_bytes(4, "little") in builder.image.data:
            raise ValueError(f"native reference to PONG OTA queue padding at {pad:#x}")
    if builder.extension_range is None:
        builder.prepare()

    def patch(address, data, label):
        builder.patch(address, PATCH_SITES[address], data, label)

    return receiver_ota_bulk.install(builder, SPEC, n.flash_source, edit_irq=patch)
