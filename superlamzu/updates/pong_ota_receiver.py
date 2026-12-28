"""PONG CPURAD .11 contracts for the shared H20 numbered OTA transport."""

from superlamzu.radio import pong_receiver_native as native
from superlamzu.targets import pong_zero as target
from superlamzu.updates import receiver_ota_bulk


_RF_Q0, _RF_STRIDE, _RF_HEADER, _RF_DEPTH, _RF_RECORD = 0x230064C8, 0x280, 12, 25, 25
_POINTER = _RF_Q0 + _RF_HEADER + _RF_DEPTH * _RF_RECORD
_FLAG = _POINTER + 2
_HEAP_START, _HEAP_END = 0x23011CA0, 0x23013CA0
_IRQ_SITES = target.RECEIVER_OTA_IRQ_SITES
_IRQ_VECTORS = (0x0E0B10F0, 0x0E0B10E0)

SPEC = dict(
    radio=0x5302C000, timer=0x53028000, grtc=0x5F99C770,
    timer_init=0x0E0B3F24, radio_init=0x0E0B3FA4, dppi_init=0x0E0B41D0,
    rf_pages=(0x53022000, 0x5300E000, 0x5302E000, 0x0FFFE000),
    channel_set=native.receiver_runtime(0x0E0C4D50), paired_address=0x230062FC,
    link=0x0E0B44C4, link_state=native.RADIO_STATE, link_offset=4,
    allocate=0x0E0BC6F8, release=0x0E0C2470,
    heap_init=0x0E0BB060, heap=0x23004BAC, heap_start=_HEAP_START, heap_end=_HEAP_END,
    reset=0x0E0B224C, report=native.REPORT, dispatch=native.LOCAL_REPLY, local_done=native.WORKER_END,
    vector_base=target.RECEIVER_CPURAD.BASE, radio_irq=44, slot_irq=40,
    radio_vector=native.receiver_runtime(0x0E0C5DEC), slot_vector=native.receiver_runtime(0x0E0C53C0),
    irq_vector_sites=_IRQ_VECTORS,
    flag=_FLAG, pointer=_POINTER, pointer_stride=1, pointer_bytes=2,
    guards={
        native.LOCAL_REPLY: bytes.fromhex("2b700be0013ce4b2e6e7a0232b702b7943b9fff798fe2b78a02b05d00022064b1a70"),
        0x0E0B2768: bytes.fromhex("dc4c002338620023b1810023b0810023"),
        0x0E0C53C0: bytes.fromhex("684620f007018d4601b50020fff7daffbde8014085467047"),
        0x0E0C5DEC: bytes.fromhex("684620f007018d4601b50020fff7d4fbbde8014085467047"),
        0x0E0B44C4: bytes.fromhex("08b5fff7dbfc20b1034b18790730c0b208bd0320fce700bf2c630023"),
        0x0E0B224C: bytes.fromhex("bff34f8f0549064bca6802f4e0621343cb60bff34f8f00bffde700bf00ed00e00400fa05"),
        0x0E0B3F24: bytes.fromhex("2de9f041282001f0f5f901254ff0ff33184cdff864806560e560c4f80833"),
        0x0E0B3FA4: bytes.fromhex("38b52c2001f0b6f90023784cc4f82032d4f8203201232361d4f82032"),
        0x0E0B3FF4: bytes.fromhex("c4f82c3e694b1b69c4f8303e684b18700423c4f8"),
        0x0E0B4190: bytes.fromhex("00c00253e743c323a363e313b8b6b4b2ec6200232e8600234000040121100100"),
        0x0E0B41D0: bytes.fromhex("70b500f00dfa4ff000430120124a134dc2f8c8311249c5f80c31124b"),
        # Cold BSS zeroes Q0. The allocator's backing range fits one 64-KiB bank.
        native.COLD_CLEAR: bytes.fromhex("08b50548054a0021121a06f0f8fdbde8084007f0b5ba00bff04e002354860023"),
        0x0E0BB060: bytes.fromhex("38b5064c064dac4201d3002038bd2046d4e9011206f089fd1434f4e7ac4b0023d44b0023"),
        0x0E0C7AC8: bytes.fromhex("00000000a01c0123002000000000000000000000"),
        0x0E0BC6F8: bytes.fromhex("02460021014b024805f09ebec1cf0b0eac4b0023"),
        0x0E0C2470: bytes.fromhex("20b1011f50f8040cfff78fbb7047"),
        # The Q0 header and all 25 native slots end before the three OTA bytes.
        native.RADIO_QUEUE_INIT: bytes.fromhex("4ff420734ff480715843054b195041f61911c2180c30184491809060704700bfc8640023"),
        0x0E0C5F00: bytes.fromhex(
            "2de9f0410646104631b31ab34ff4207808fb06f7114ce35de519ebb9192095f802c0"
            "07f10c0310fb0c30204400f0f2f8ab782a790133dbb29a4298bf0023"),
        0x0E0C5F60: bytes.fromhex(
            "2de9f843074699b192b1eff31188602080f31288bff36f8f4ff4207909fb07f5184c"
            "605d661930b188f31188bff36f8f0020bde8f883192096f802e005f10d0300fb0e5c"
            "10fb0e30a44420448cf80c2000f0b0f8"),
        0x0E0C6114: bytes.fromhex("5ff800f083240c0e"),
        0x0E0C4D50: bytes.fromhex("054bd3f80c2722f00042c3f80c270122c3f80807da67704700c00253"),
        **_IRQ_SITES,
    },
)


def install(builder):
    """Keep normal IRQs on the native copied handlers until OTA takes RF."""
    if (builder.target.model, builder.target.role) != (target.RECEIVER_CPURAD.model,
                                                        target.RECEIVER_CPURAD.role):
        raise ValueError("PONG bulk transport requires the CPURAD APP")
    if _FLAG + 1 != _RF_Q0 + _RF_STRIDE:
        raise ValueError("PONG OTA state no longer fits the end of RF Q0")
    if builder.extension_range is None:
        builder.prepare()

    def patch(address, data, label):
        builder.patch(address, _IRQ_SITES[address], data, label)

    return receiver_ota_bulk.install(builder, SPEC, lambda address: address, edit_irq=patch)
