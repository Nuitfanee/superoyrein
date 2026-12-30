"""PONG_ZERO DM196 factory-image facts established from local HEX inputs."""
from dataclasses import dataclass

from superlamzu.targets.firmware_catalog import factory_path


USB_VID, MOUSE_APP_PID, RECEIVER_APP_PID = 0x373E, 0x0085, 0x0086
MRAM_BASE, MRAM_BYTES = 0x0E000000, 0x200000


@dataclass(frozen=True)
class NativeImage:
    name: str
    model: str
    role: str
    stock: object
    sha256: str
    base: int
    span: int
    sp: int
    reset: int
    sensor: str | None = None
    wr: int | None = None
    rd: int | None = None
    app_extension: tuple[int, int] | None = None

    @property
    def NAME(self):
        return self.name

    @property
    def STOCK(self):
        return self.stock

    @property
    def BASE(self):
        return self.base

    @property
    def SPAN(self):
        return self.span

    @property
    def SP(self):
        return self.sp

    @property
    def RESET(self):
        return self.reset

    @property
    def WR(self):
        return self.wr

    @property
    def RD(self):
        return self.rd

    def flash_source(self, address):
        return address


MOUSE = NativeImage(
    name="PONG_ZERO DM196 Mouse APP 00.00.04.11",
    model="PONG_ZERO",
    role="mouse",
    stock=factory_path("PONG_ZERO", "mouse"),
    sha256="6d0b30a3ba990091c71e4aea1815348dc2cc83123362f50a96e23518c29df3e7",
    base=0x0E067000,
    span=0x26834,
    sp=0x2301A3C0,
    reset=0x0E0731A5,
    sensor="PAW3950",
    wr=0x0E06BE94,
    rd=0x0E06BF24,
    app_extension=(0x0E08D840, 0x0E096000),
)

RECEIVER_CPURAD = NativeImage(
    name="PONG_ZERO DM196 Dongle CPURAD APP 00.00.04.11",
    model="PONG_ZERO",
    role="receiver_cpurad",
    stock=factory_path("PONG_ZERO", "receiver_cpurad"),
    sha256="e9bea000db908d16f85306ad04f866a2c7b1f026d91d1a0895c839a805ff34ea",
    base=0x0E0B1000,
    span=0x16E14,
    sp=0x23011CA0,
    reset=0x0E0B5175,
    app_extension=(0x0E0C7E20, 0x0E0D0000),
)

IMAGES = {
    MOUSE.role: MOUSE,
    RECEIVER_CPURAD.role: RECEIVER_CPURAD,
}

# Native data ranges are relative to the MRAM base.
FACTORY_DATA_RANGES = {
    MOUSE.role: ((0x1A6000, 0x1A6050), (0x1A7000, 0x1A72B0), (0x1A8000, 0x1A8570),
                 (0x1A9000, 0x1DB000), (0x1DB000, 0x1DB110)),
    RECEIVER_CPURAD.role: ((0x114000, 0x114060), (0x114800, 0x114810), (0x1FE000, 0x1FF000)),
}

MOUSE_RAM_CODE = (0x0E086A44, 0x23000C58, 0x4828)
MOUSE_RAM_DATA = (0x0E08B26C, 0x23005480, 0x25C0)
RECEIVER_RAM_CODE = (0x0E0C36BC, 0x230007A0, 0x2B40)
RECEIVER_RAM_DATA = (0x0E0C61FC, 0x230032E0, 0x1C08)


def mouse_runtime(address):
    src, dst, size = MOUSE_RAM_CODE
    return dst + address - src if src <= address < src + size else address


def receiver_runtime(address):
    src, dst, size = RECEIVER_RAM_CODE
    return dst + address - src if src <= address < src + size else address


MOUSE_QUEUE_REBUILD = 0x0E0720C4
MOUSE_QUEUE_BASE, MOUSE_QUEUE_STRIDE = 0x2300D134, 0x124
MOUSE_QUEUE2 = MOUSE_QUEUE_BASE + 2 * MOUSE_QUEUE_STRIDE
MOUSE_POLICY_STATE = 0x2300D3EC
MOUSE_POLICY_STATE_BYTES = 8
MOUSE_SESSION_POINTER = 0x2300D3F5
MOUSE_RECIPE_GENERATION = 0x2300D3F8
MOUSE_RECIPE_LANDING_SNAPSHOT = 0x2300D400
MOUSE_LANDING_STANDBY_WRITE = 0x0E07C854
MOUSE_LIVE_DELTA_OWNER = 0x2300D3FC
MOUSE_ACCUMULATOR_OWNER = 0x2300D3FD
MOUSE_SENSOR_RECEIVE_SITE = 0x0E07CCB0
MOUSE_SENSOR_RECEIVE = 0x0E07ADD8
MOUSE_HEAP = (0x23007714, 0x2301A3C0, 0x2000)
MOUSE_HEAP_INIT, MOUSE_ALLOC, MOUSE_FREE = 0x0E07AC2C, 0x0E07C3AC, 0x0E0832BE
MOUSE_SESSION_SITES = {
    MOUSE_SENSOR_RECEIVE_SITE: bytes.fromhex("fef792f8"),
}
MOUSE_CONFIG_REPLY, MOUSE_CONFIG_UNLOCK = 0x0E06FE86, 0x0E06FE98
MOUSE_POLICY_SITES = {
    0x0E06DCDC: bytes.fromhex("31e2060e"),          # delayed rate-selection callback pointer
    0x0E0885F0: bytes.fromhex("8b1f3a2b70b50446"),  # RAM Feature mailbox ingress
    0x0E06FE3A: bytes.fromhex("fef75bfd"),          # configuration worker group 1
    MOUSE_CONFIG_REPLY: bytes.fromhex("14f0efff"),  # Q5 configuration reply enqueue
    MOUSE_CONFIG_UNLOCK: bytes.fromhex("0bf07af8"), # release configuration worker mutex
    0x0E07CCD2: bytes.fromhex("019b013b0c2bf1d8"),  # sensor worker, after burst quiesce
    0x0E07CD56: bytes.fromhex("01214720"),          # stock CPI common commit
    0x0E07CCBE: bytes.fromhex("fff7ddfc"),          # release sampling gate
    0x0E071D72: bytes.fromhex("00f0a7f9"),          # wireless queue initialization
}
MOUSE_RECIPE_SITES = {
    MOUSE_LANDING_STANDBY_WRITE: bytes.fromhex("eff71efb"),  # native shallow REST 00:79 write
}
MOUSE_LOD_PROFILE_GATE, MOUSE_LOD_REJECT = 0x0E06EECA, 0x0E06E9FC
MOUSE_LOD_EVENT_APPLY, MOUSE_LOD_EVENT_QUALITY = 0x0E07CE62, 0x0E07CE88
MOUSE_LOD_SPI_APPLY, MOUSE_LOD_SPI_SEQUENCE = 0x0E083318, 0x0E083326
MOUSE_LOD_SITES = {
    MOUSE_LOD_PROFILE_GATE: bytes.fromhex("00f07f02551e012d02d9072a7ff491ad"),
    MOUSE_LOD_EVENT_APPLY: bytes.fromhex("03f07f0336d4022b"),
    MOUSE_LOD_SPI_APPLY: bytes.fromhex("030610b5"),
}
MOUSE_RELAY_SITES = {
    0x0E088C84: bytes.fromhex("08bf00204ff00006"),
}
MOUSE_RELAY = dict(sites=MOUSE_RELAY_SITES, calls=(0x0E088CF6,), skip=0x0E088CCC,
                   length=0x2300CC5A, cursors=(0x2300D448, 0x2300D44A),
                   copy=MOUSE_RAM_CODE)
MOUSE_SAVED_SITES = {
    0x0E06CA02: bytes.fromhex("04f00df9"),          # cold native profile load
}
MOUSE_WARM_SITES = {
    0x0E06B9D8: bytes.fromhex("00f0e0f9"),          # before native PM stops synchronous SPI
    0x0E07C7E6: bytes.fromhex("084b1a78"),          # after native deep-sleep suspend
    0x0E07C812: bytes.fromhex("2c4b1b78"),          # after native standby suspend
    0x0E07C800: bytes.fromhex("fff73cbf"),          # deep-sleep bus release
    0x0E07C8BC: bytes.fromhex("fff7defe"),          # standby bus release
    0x0E0703CA: bytes.fromhex("0b240020"),          # before native warm product probe
    0x0E07CB6A: bytes.fromhex("fff795fd"),          # before native warm READY and SPI
}
MOUSE_SENSOR_SPI_ORIGINAL = {
    0x0E087616: bytes.fromhex("0122b0463746193522609540"),
    0x0E08764C: bytes.fromhex("01236425c4f804916360"),
    0x0E06BEF2: bytes.fromhex("022016f067fc"),
    0x0E06BF8C: bytes.fromhex("072011f06bfc"),
    0x0E06BE94: bytes.fromhex("024670b5"),
    0x0E06BF24: bytes.fromhex("f8b50246"),
    0x0E06BEDE: bytes.fromhex("b0470446"),
    0x0E06BEEE: bytes.fromhex("b0470446"),
    0x0E06BF6A: bytes.fromhex("b8470446"),
    0x0E06BF80: bytes.fromhex("b8470446"),
}
MOUSE_SENSOR_SPI_SITES = MOUSE_SENSOR_SPI_ORIGINAL
MOUSE_CURRENT_THREAD, MOUSE_PAW_THREAD = 0x2300B4A4, 0x23009D90
MOUSE_CPI_SITES = {
    0x0E07C5C0: bytes.fromhex("094b02901880094b03911980"),  # native CPI request pair
    0x0E07CDD8: bytes.fromhex("5b4b1988"),                  # mode 5 CPI restore tail
}
MOUSE_LIVE_DELTA_SITES = {
    0x0E088640: bytes.fromhex("f7b5eff311836022"),  # wired accumulator consumer
    0x0E0886E4: bytes.fromhex("0146f8b5eff31183"),  # RF accumulator consumer
    0x0E088ACC: bytes.fromhex("02f0b6fb03460028"),  # report fallback before shared wired staging
    0x0E08A898: bytes.fromhex("2de9f0414ff49274"),  # fixed-width queue producer
    0x0E088F14: bytes.fromhex("2de9ff410e460446"),  # native frame builder
}
MOUSE_FRAGMENT_TURN_SITES = {
    0x0E0898CC: bytes.fromhex("0122814b1a7008230a7884f88631"), # RX before uplink retirement
    0x0E0897C6: bytes.fromhex("082384f8863100230b70"),         # short TX completion, before state publication
    0x0E08A6D4: bytes.fromhex("002f3ed1d0f85cc5"),             # fast edge before TXEN, 1K-4K
    0x0E08A784: bytes.fromhex("002e3cd1d0f85c75"),             # fast edge before TXEN, 8K
    0x0E088F2C: bytes.fromhex("dff8d88198f800708fb9"),         # active-frame guard before Q5 pop
    0x0E072114: bytes.fromhex("f0bd00bf"),                     # end of native queue rebuild
}
MOUSE_WIRED_PHASE_SITES = {
    0x0E075C98: bytes.fromhex("a2f86833"),
    0x0E075FEC: bytes.fromhex("138a8bb9"),
    0x0E08782A: bytes.fromhex("01f037f9184a18491378"),
    0x0E0706E2: bytes.fromhex("3c70bde8f081"),
}
MOUSE_MOTION_SITES = {
    0x0E07038C: bytes.fromhex("8d290023"),          # cold decoded PAW callback
    0x0E070450: bytes.fromhex("8d290023"),          # warm decoded PAW callback
    0x0E08891E: bytes.fromhex("7378002b00f0928013b0"),  # copied callback's lift dispatch
}
MOUSE_DONE_FIFO_BASE = 0x2300D400
MOUSE_LINK_STATE = 0x2300D440
MOUSE_RADIO_SHIFT = 0x2300D444
MOUSE_DONE_FIFO_SITES = {
    0x0E07CCCE: bytes.fromhex("fff7e3fc"),          # valid PAW dequeue, before the SPI lock
}
MOUSE_PLOCK_RATE_SITES = {
    0x0E06E278: bytes.fromhex("fdf714ff"),
    0x0E06E2F6: bytes.fromhex("fdf7d5fe"),
    0x0E06E330: bytes.fromhex("fdf7b8fe"),
}
MOUSE_PLOCK_IRQ_SITE = 0x0E08A69C
MOUSE_PLOCK_SITES = MOUSE_PLOCK_RATE_SITES | {MOUSE_PLOCK_IRQ_SITE: bytes.fromhex("684620f007018d46")}
MOUSE_SLOT_SITES = {0x0E087874: bytes.fromhex("03f086fc03f040fc")}
MOUSE_TIMER, MOUSE_TIMER_READY = 0x5F9A2000, 0x2300B75F
MOUSE_TICKS_PER_MS, MOUSE_REPORT_DIVIDER = 0x2300B760, 0x2300C9C3
MOUSE_NATIVE_8K_US = 115
MOUSE_TRANSPORT, MOUSE_HFXO_HELD = 0x2300C9BC, 0x2300B77C
MOUSE_TIMER_START, MOUSE_TIMER_STOP, MOUSE_HFXO_OFF = 0x0E06BFBC, 0x0E06C050, 0x0E06C7C0
MOUSE_TIMER_START_CALLS = (0x0E06CA1C, 0x0E06B7E8)
MOUSE_TIMER_STOP_CALL, MOUSE_HFXO_OFF_CALL, MOUSE_TRANSPORT_UNLOCK = 0x0E06B9C8, 0x0E06BA10, 0x0E06E468
MOUSE_TRANSPORT_CALLS = {0x0E06E496: 0x0E06B95C, 0x0E06E4EE: 0x0E06BA84, 0x0E06E510: 0x0E06BA84}
MOUSE_CLOCK_SITES = {
    MOUSE_TIMER_START_CALLS[0]: bytes.fromhex("fff7cefa"),
    MOUSE_TIMER_START_CALLS[1]: bytes.fromhex("00f0e8fb"),
    MOUSE_TIMER_STOP_CALL: bytes.fromhex("00f042fb"),
    MOUSE_HFXO_OFF_CALL: bytes.fromhex("00f0d6fe"),
    0x0E06E496: bytes.fromhex("fdf761fa"),
    0x0E06E4EE: bytes.fromhex("fdf7c9fa"),
    0x0E06E510: bytes.fromhex("fdf7b8fa"),
}
MOUSE_FLL_DEVICE, MOUSE_FLL_INIT = 0x0E0850E8, 0x0E076AD4
MOUSE_FLL_ACCURATE, MOUSE_FLL_TRANSITIONS = 0x2300AEFC, 0x0E085FB8
MOUSE_FLL_MANAGER, MOUSE_FLL_REQUEST, MOUSE_FLL_RELEASE, MOUSE_FLL_CANCEL = (
    0x0E081910, 0x0E081976, 0x0E081960, 0x0E07E076)
GLOBAL_CLOCK = {
    MOUSE.role: dict(
        mhz=320, init=0x0E0769F8, device=0x0E085520, table=0x0E085FA8,
        boot=0x0E076A30, request=0x0E07A3BC,
        ipc_state=0x2300B450, ipc_send=0x0E0826B2, notify=0x0E081630,
        wait=0x0E07B0FC, wait_scheduler=0x0E07B8B4, manager_init=0x0E07DEF8, memset=0x0E084D58,
        preimages={
            0x0E076A2E: bytes.fromhex("2946032003f0c3fc"),
            0x0E0769BC: bytes.fromhex("70b504460af013ffa4f10805c0f103002946c0b203f0f4fc"),
            0x0E07A3BC: bytes.fromhex("07b50a4b1b7973b140f60113cdf802108df80600"),
            0x0E085520: bytes.fromhex("e368080ea85f080e1857080e6273002380550023f969070e"),
            0x0E085FA8: bytes.fromhex("0090d0030020a1070040420f00d01213"),
        }),
    RECEIVER_CPURAD.role: dict(
        mhz=320, init=0x0E0B823C, device=0x0E0C2AA8, table=0x0E0C3020,
        boot=0x0E0B8274, request=0x0E0BA98C,
        ipc_state=0x23007474, ipc_send=0x0E0C1A34, notify=0x0E0C1056,
        wait=0x0E0BB4F8, wait_scheduler=0x0E0BBC3C, manager_init=0x0E0BD572, memset=0x0E0C249C,
        preimages={
            0x0E0B8272: bytes.fromhex("2946032002f089fb"),
            0x0E0B8200: bytes.fromhex("70b5044609f004f8a4f10805c0f103002946c0b202f0bafb"),
            0x0E0BA98C: bytes.fromhex("07b50a4b1b7973b140f60113cdf802108df80600"),
            0x0E0C2AA8: bytes.fromhex("93350c0e20300c0e402b0c0ef24a0023403300233d820b0e"),
            0x0E0C3020: bytes.fromhex("0090d0030020a1070040420f00d01213"),
        }),
}
RECEIVER_VERSION_SITES = {
    0x0E0B2748: bytes.fromhex("2b7943b9"),          # local reply and unsupported group
}
RECEIVER_RELAY_SITES = {
    0x0E0B2700: bytes.fromhex("1b4bdc78"),          # connected target2 length scan
}
RECEIVER_Q5_SITES = {
    0x0E0B2340: bytes.fromhex("40221846"),          # accepted Feature SET, before clearing the report
    0x0E0B2730: bytes.fromhex("0ff04aff"),          # target2 downlink enqueue
    0x0E0B23D2: bytes.fromhex("10f056f8"),          # vendor Feature GET
    0x0E0C48A0: bytes.fromhex("012b08bf0021264f"),  # RAM decoder, type 5 only
}
RECEIVER_FINE_CAPTURE_SITES = {
    0x0E0B7AC2: bytes.fromhex("05232269"),          # DWC2 SOF after snapshot and clear
    0x0E0B7AD4: bytes.fromhex("1bf4805f"),          # USB interrupt lifecycle flags
    0x0E0B2116: bytes.fromhex("09f01bff"),          # native main thread, before watchdog delay
}
RECEIVER_FINE_CONTROL_SITES = {
    0x0E0B4376: bytes.fromhex("08f0f1fc"),          # RF STOP after native PID reset
    0x0E0C5792: bytes.fromhex("0027394b1f70394b1f70394b"),  # native AD sequence reset
}
RECEIVER_DELIVERY_SITES = {
    0x0E0C4780: bytes.fromhex("01a8019300f09afe"),          # native RF pop, before callback
    0x0E0C3F44: bytes.fromhex("014608b50e4802f0e7f818b1"),  # relative compact Q1 callback
    0x0E0C3970: bytes.fromhex("30b5194b89b01b78"),          # 8 kHz report path
    0x0E0C3A68: bytes.fromhex("194b98470028c5d1"),          # paced report path
    0x0E0C3A98: bytes.fromhex("104b9847"),                  # retire only on completion
    0x0E0C3D08: bytes.fromhex("2148118002f00afa"),          # native busy watchdog
    0x0E0B1CF8: bytes.fromhex("0af092ff"),                  # suspend busy clear
    0x0E0B2C8E: bytes.fromhex("d3e8ef1fc3e8e02f0028f9d1"),  # configure busy clear
    0x0E0B2ECC: bytes.fromhex("352b0b0e"),                  # native bus notification
    0x0E0B7ACA: bytes.fromhex("0d94d2f89830"),              # DWC2 SOF tail
    0x0E0B7AE4: bytes.fromhex("08f030fa"),                  # DWC2 reset before native flush
    0x0E0C00D4: bytes.fromhex("fff743fb"),                  # native DWC2 enqueue
    0x0E0C2D58: bytes.fromhex("1d180023"),                  # EP81 IN completion callback
}
RECEIVER_USB_RATE_SITES = {
    0x0E0B1CF8: bytes.fromhex("0af092ff"),                  # suspend clears the motion claim
    0x0E0B2C8E: bytes.fromhex("d3e8ef1f"),                  # reconfigure clears the motion claim
    0x0E0B2CA8: bytes.fromhex("00f0f8ff"),                  # configure-time RF rate sync
    0x0E0B2CB8: bytes.fromhex("174b9847"),                  # both resume paths, before publishing state 2
    0x0E0B3C50: bytes.fromhex("0f4bd3e8af4fc4b9"),          # native RF-up callback's blocked decision
    0x0E0C2D58: bytes.fromhex("1d180023"),                  # native HID IN completion pointer
    0x0E0C36BC: bytes.fromhex("08b502f06dfd0021"),          # start native SOF routing
    0x0E0C3760: bytes.fromhex("00221020104b1149"),          # return to free-running TIMER130
    0x0E0C3838: bytes.fromhex("fff740ffbde80840fff756bf"),  # rearm from the inactive SOF callback
    0x0E0C3D08: bytes.fromhex("2148118002f00afad1e7"),      # motion claim timeout, RAM timer callback
    0x0E0C4132: bytes.fromhex("062b1ed19df81730a3b9"),      # queued RF link status, RAM worker
    0x0E0C610C: bytes.fromhex("5ff800f021b10b0e"),          # copied no-wait app queue put veneer
}
RECEIVER_STAGING_SITES = {
    0x0E0B3E08: bytes.fromhex("5d180023"),  # native EGU decoded-report callback
    0x0E0BCD5C: bytes.fromhex("08b50020"),
    0x0E0C5B04: bytes.fromhex("94f80a3198f8002003f001039a4200f05181"),
}
RECEIVER_CHANNEL_SITES = {
    0x0E0C4A40: bytes.fromhex("00222de9f04f1646"),  # native five-slot table generator
    0x0E0B208E: bytes.fromhex("01f0b3f8"),          # cold native receiver settings load
}
RECEIVER_OTA_IRQ_SITES = {
    0x0E0B10E0: bytes.fromhex("a5240023"),  # TIMER40, copied native entry
    0x0E0B10F0: bytes.fromhex("d12e0023"),  # RADIO44, copied native entry
}
MOUSE_SYNC_SITES = {
    0x0E08A208: bytes.fromhex("d2b284f8c72094f8c62050460132aaf1800100f0c7ff"),  # new report DMA copy
    0x0E08A3EA: bytes.fromhex("dbb284f8c73094f8c620a9f18001013200f0d7fe"),      # new idle DMA copy
    0x0E0892AC: bytes.fromhex("f8b5984c2378002b"),                              # CC3 and native grid restore
}
RECEIVER_SYNC_SITES = {
    0x0E0C5B50: bytes.fromhex("fef75aff99f8002098f8003043ea420384f84a31"),
    0x0E0C5B6A: bytes.fromhex("94f80a31834a9b081360"),
}
PATCH_SITES = {
    MOUSE.role: (MOUSE_SYNC_SITES | MOUSE_POLICY_SITES | MOUSE_RELAY_SITES | MOUSE_WARM_SITES | MOUSE_SENSOR_SPI_SITES | MOUSE_SAVED_SITES |
                 MOUSE_CPI_SITES | MOUSE_SESSION_SITES | MOUSE_RECIPE_SITES | MOUSE_LOD_SITES |
                 MOUSE_LIVE_DELTA_SITES | MOUSE_FRAGMENT_TURN_SITES |
                 MOUSE_CLOCK_SITES | MOUSE_WIRED_PHASE_SITES | MOUSE_MOTION_SITES |
                 MOUSE_DONE_FIFO_SITES | MOUSE_PLOCK_SITES |
                 MOUSE_SLOT_SITES |
                 {GLOBAL_CLOCK[MOUSE.role]["boot"]: b"\x03"}),
    RECEIVER_CPURAD.role: (RECEIVER_SYNC_SITES | RECEIVER_VERSION_SITES | RECEIVER_RELAY_SITES | RECEIVER_Q5_SITES |
                          RECEIVER_FINE_CAPTURE_SITES | RECEIVER_FINE_CONTROL_SITES | RECEIVER_DELIVERY_SITES |
                          RECEIVER_USB_RATE_SITES | RECEIVER_STAGING_SITES |
                          RECEIVER_CHANNEL_SITES | RECEIVER_OTA_IRQ_SITES |
                          {GLOBAL_CLOCK[RECEIVER_CPURAD.role]["boot"]: b"\x03"}),
}


def image_for_role(role):
    try:
        return IMAGES[role]
    except KeyError:
        raise ValueError(f"unsupported PONG_ZERO image role: {role}") from None
