"""PONG_ZERO DM196 stock 00.00.04.00: APPs, runtime copies and owned extents."""

from superlamzu.targets.firmware_catalog import factory_path
from superlamzu.targets.pong_zero import MRAM_BASE, MRAM_BYTES, NativeImage


MODEL, FACTORY_VERSION = "PONG_ZERO", "00.00.04.00"

MOUSE = NativeImage(
    name=f"{MODEL} DM196 Mouse APP {FACTORY_VERSION}",
    model=MODEL, role="mouse",
    stock=factory_path(MODEL, "mouse", FACTORY_VERSION),
    sha256="9300eab49608422c14ac4fe9870b8a8e759dacb33135aeab4b37cdec3d997f26",
    base=0x0E067000, span=0x24EA4, sp=0x23018660, reset=0x0E073295,
    sensor="PAW3950", wr=0x0E06B8D8, rd=0x0E06B948,
    app_extension=(0x0E08BEB0, 0x0E096000),
)
RECEIVER_CPURAD = NativeImage(
    name=f"{MODEL} DM196 Dongle CPURAD APP {FACTORY_VERSION}",
    model=MODEL, role="receiver_cpurad",
    stock=factory_path(MODEL, "receiver_cpurad", FACTORY_VERSION),
    sha256="05d4f13ff11d4b731c9c8ab6378524afc4ddddf546a194ff68c62961abe6ea8c",
    base=0x0E0B1000, span=0x16274, sp=0x23011C60, reset=0x0E0B4ED5,
    app_extension=(0x0E0C7280, 0x0E0D0000),
)
IMAGES = {MOUSE.role: MOUSE, RECEIVER_CPURAD.role: RECEIVER_CPURAD}

# Offsets from MRAM_BASE. Reserve the receiver's high factory data page as well.
FACTORY_DATA_RANGES = {
    MOUSE.role: ((0x1A6000, 0x1A6050), (0x1A7000, 0x1A72B0), (0x1A8000, 0x1A8570),
                 (0x1A9000, 0x1DB000), (0x1DB000, 0x1DB110)),
    RECEIVER_CPURAD.role: ((0x114000, 0x114060), (0x114800, 0x114810), (0x1FE000, 0x1FF000)),
}

MOUSE_RAM_CODE = (0x0E086DA4, 0x23000C58, 0x2BC8)
MOUSE_RAM_DATA = (0x0E08996C, 0x23003820, 0x2530)
RECEIVER_RAM_CODE = (0x0E0C389C, 0x230007A0, 0x1EC0)
RECEIVER_RAM_DATA = (0x0E0C575C, 0x23002660, 0x1B10)

MOUSE_QUEUE_BASE, MOUSE_QUEUE_STRIDE = 0x2300B3AB, 0x12A
MOUSE_QUEUE2 = MOUSE_QUEUE_BASE + 2 * MOUSE_QUEUE_STRIDE
MOUSE_POLICY_STATE, MOUSE_POLICY_STATE_BYTES = 0x2300B66C, 8
MOUSE_SESSION_POINTER, MOUSE_RECIPE_GENERATION = 0x2300B675, 0x2300B678
MOUSE_HEAP = (0x23005A24, MOUSE.sp, 0x2000)
MOUSE_HEAP_INIT, MOUSE_ALLOC, MOUSE_FREE = 0x0E07AD4C, 0x0E07C4CC, 0x0E0835DA
MOUSE_TRANSPORT = 0x2300AD45


def _runtime(address, copy):
    src, dst, length = copy
    return dst + address - src if src <= address < src + length else address


def mouse_runtime(address):
    return _runtime(address, MOUSE_RAM_CODE)


def receiver_runtime(address):
    return _runtime(address, RECEIVER_RAM_CODE)


def mouse_layout():
    from superlamzu.platforms.emulation import MemoryLayout

    return MemoryLayout(((0x23000000, 0x30000),), 0x2302E000, 0x2302FF00,
                        ((MOUSE.base, 0x23000000, 0x79C), MOUSE_RAM_CODE, MOUSE_RAM_DATA))


def receiver_layout():
    from superlamzu.platforms.emulation import MemoryLayout

    return MemoryLayout(((0x23000000, 0x30000),), 0x2302E000, 0x2302FF00,
                        ((RECEIVER_CPURAD.base, 0x23000000, 0x79C),
                         RECEIVER_RAM_CODE, RECEIVER_RAM_DATA))


# Both stock init wrappers call the original IPC rate request with selector 3.
# Selector 0 requests 320 MHz through that same asynchronous native path.
GLOBAL_CLOCK = {
    MOUSE.role: dict(
        mhz=320, init=0x0E076B98, device=0x0E0858A0, table=0x0E0862F4,
        boot=0x0E076BD0, request=0x0E07A55C,
        ipc_state=0x2300A680, ipc_send=0x0E0829CE, notify=0x0E08194C,
        wait=0x0E07B21C, wait_scheduler=0x0E07B9D4, manager_init=0x0E07E222,
        memset=0x0E08505E,
        preimages={
            0x0E076BCE: bytes.fromhex("2946032003f0c3fc"),
            0x0E076B5C: bytes.fromhex("70b504460af0d1ffa4f10805c0f103002946c0b203f0f4fc"),
            0x0E07A55C: bytes.fromhex("07b50a4b1b7973b140f60113cdf802108df80600"),
            0x0E0858A0: bytes.fromhex("2b6c080ef462080e985a080e7256002320390023996b070e"),
            0x0E0862F4: bytes.fromhex("0090d0030020a1070040420f00d01213"),
        }),
    RECEIVER_CPURAD.role: dict(
        mhz=320, init=0x0E0B7DE4, device=0x0E0C2C40, table=0x0E0C316C,
        boot=0x0E0B7E1C, request=0x0E0BA834,
        ipc_state=0x23007610, ipc_send=0x0E0C1B82, notify=0x0E0C0F90,
        wait=0x0E0BB320, wait_scheduler=0x0E0BBAD8, manager_init=0x0E0BD488,
        memset=0x0E0C25E6,
        preimages={
            0x0E0B7E1A: bytes.fromhex("2946032002f009fd"),
            0x0E0B7DA8: bytes.fromhex("70b5044609f0cdf9a4f10805c0f103002946c0b202f03afd"),
            0x0E0BA834: bytes.fromhex("07b50a4b1b7973b140f60113cdf802108df80600"),
            0x0E0C2C40: bytes.fromhex("5e370c0e6c310c0ed82c0c0ec23d0023c0260023e57d0b0e"),
            0x0E0C316C: bytes.fromhex("0090d0030020a1070040420f00d01213"),
        }),
}
