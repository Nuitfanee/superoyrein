"""Version-specific target facts; no USB access or firmware writes on import."""
from pathlib import Path
from superlamzu.targets.firmware_catalog import factory_path

ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "references" / "hyperdrako"
STOCK = factory_path('THORN_V2', 'mouse')
LANDMARKS = STOCK.with_suffix('.landmarks.csv')
DOWNSHIFT_STARTUP_SITE = 0x0E087018

VID, APP_PID, BL_PID = 0x37B0, 0x0040, 0x0041
# Wired application identities for the cross-model sensor-tune command only.
SENSOR_TUNE_PIDS = {'thorn': APP_PID, 'maya-x': 0x0044, 'maya-s': 0x0050}
BASE, SP, RESET, SPAN = 0x0E067000, 0x2301AAC0, 0x0E074FA1, 170500
# Native executable MRAM; the full factory backup is erased to the next slot.
APP_EXTENSION = (0x0E090A10, 0x0E106000)
WR, RD = 0x0E06CE70, 0x0E06CEE0
PACKET = 0x2300BDC8
SETTINGS, PROFILE_STRIDE = 0x23008510, 232
ACTIVE_PROFILE = SETTINGS + 4
RELOAD_DB, SCHEDULE_SAVE = 0x0E06B20C, 0x0E072860
GROUP1 = 0x0E06FDF4
RAM_SRC, RAM_RUN, RAM_LEN = 0x0E0897CC, 0x23000C58, 0x4BE8
MOUSE_RELAY = dict(sites={0x0E08AADA: bytes.fromhex('012a08bf0022254fdff898a0'),
                          0x0E08ABAE: bytes.fromhex('012a08bf0022244fdff89480')},
                   calls=(0x0E08AB38, 0x0E08AC0C), length=0x2300D47F,
                   cursors=(0x2300D47B, 0x2300D47D), limit=0x2300BE8D,
                   copy=(RAM_SRC, RAM_RUN, RAM_LEN))
RAM_DATA_SRC, RAM_DATA_RUN, RAM_DATA_LEN = 0x0E08E3B4, 0x23005840, 0x2648
ADV_RAM, ADV_BYTES = 0x2300DAFC, 188
# Target-native sensor/radio entry points checked against 00.00.01.16.
REPORT_TIMER, RADIO_EVENT = 0x5F9A2000, 0x53028158
RADIO_STATE, RADIO_QUEUE0, RADIO_QUEUE2 = 0x2300D560, 0x2300D83B, 0x2300DA8F
REPORT_DIVIDER, TICKS_PER_MS, HOP_INDEX = 0x2300D225, 0x2300CCC3, 0x2300CAE4
SENSOR_MODE, SENSOR_VARIANT = 0x2300E07D, 0x2300E07C
SENSOR_CPI_X, SENSOR_CPI_Y, SENSOR_CPI_POST = 0x2300CAF8, 0x2300CAF6, 0x0E07E524
RADIO_IRQ, RECIPE_DISPATCH = 0x23003788, 0x23003C6C
SNAPSHOT_POINTER, NATIVE_ALLOC = 0x2300DAF9, 0x0E07E1B8
SNAPSHOT_STORAGE_BYTES = 344
NATIVE_FREE = 0x0E08506E
NATIVE_FREE_PREIMAGE = bytes.fromhex('20b1011f50f8040cfff737bb7047')
NATIVE_CLOCK_DEVICE, NATIVE_CLOCK_READY = 0x0E087C50, 0x2300CCC2
NATIVE_CLOCK_REQUEST, NATIVE_CLOCK_RELEASE = 0x0E083726, 0x0E083710
NATIVE_CLOCK_MANAGER, NATIVE_CLOCK_CANCEL = 0x0E0836C0, 0x0E07FE94
NATIVE_CLOCK_PREIMAGES = {
    NATIVE_CLOCK_DEVICE: bytes.fromhex('fc95080ecc8c080e4883080ea477002334c300237189070e'),
    NATIVE_CLOCK_REQUEST: bytes.fromhex('10b51446fff7c9ff20b12146'),
    NATIVE_CLOCK_RELEASE: bytes.fromhex('08b5fff7d5ff18b1bde80840'),
    NATIVE_CLOCK_MANAGER: bytes.fromhex('10b5044611b900691c3010bd'),
    NATIVE_CLOCK_CANCEL: bytes.fromhex('38b5a8b1a1b1eff311856022'),
}
REPORT_TIMER_INIT, REPORT_TIMER_STOP = 0x0E06D0EC, 0x0E06D180
REPORT_TIMER_INIT_CALLS = (0x0E06DA96, 0x0E06C71A)
REPORT_TIMER_STOP_CALL = 0x0E06C8C2
HFXO_OFF, HFXO_OFF_CALL = 0x0E06D824, 0x0E06C97E
REPORT_TIMER_SET_PERIOD = 0x0E06D1D4
REPORT_TIMER_PERIOD_CALLS = {
    0x0E06F792: bytes.fromhex('fdf71ffd'),
    0x0E06F83A: bytes.fromhex('fdf7cbfc'),
    0x0E06F892: bytes.fromhex('fdf79ffc'),
    0x0E06F92A: bytes.fromhex('fdf753fc'),
}
# IRQ40's COMPARE6 precedes the native CC3 wrap by ten radio timer ticks.
# All capture/compare channels on TIMER020 retain their stock owners.
SLOT_SAMPLE = dict(
    timer=0x53028000, reader_irq=418, grtc=0x5F99C770, gpio_read=0x0E07F652,
    pin=8, applied_sync=0x2300E07B, spi_busy=0x2300CCC1,
    frozen=0x2300D546, quantum=0x2300CAEE, locks=(0x2300CA64,0x2300CA6C),
    irq_tail=0x0E06D0CE, end_tail=0x0E06CBA0, original_tail=0x0E0751A8,
    guards={
        0x23003788: bytes.fromhex('10b5384cd4f8583123b10023c4f85831'),
        0x0E06D09C: bytes.fromhex('684620f007018d4619b50e4b'),
        0x0E06D0CE: bytes.fromhex('08f06bf807f009fe'),
        0x0E06CB94: bytes.fromhex('002301210c48237012f09efd08f002fb'),
        0x0E07F652: bytes.fromhex('07b5019001a8ecf756ff019bc068d840'),
    })
NATIVE_CLOCK_HOOK_PREIMAGES = {
    0x0E06DA96: bytes.fromhex('fff729fb'),
    0x0E06C71A: bytes.fromhex('00f0e7fc'),
    REPORT_TIMER_STOP_CALL: bytes.fromhex('00f05dfc'),
    HFXO_OFF_CALL: bytes.fromhex('00f051ff'),
}
# Global-domain boot selection is separate from the sensor FLL16M client.
GLOBAL_CLOCK_MOUSE = dict(
    mhz=320, init=0x0E078894, device=0x0E0880D8, table=0x0E088CB0,
    boot=0x0E0788CC, request=0x0E07C248,
    ipc_state=0x2300C8E0, ipc_send=0x0E07C4FC,
    notify=0x0E0833E0, wait=0x0E07CF08, wait_scheduler=0x0E07D6C0,
    manager_init=0x0E07FD16, memset=0x0E08782E,
    preimages={
        0x0E0880D8: bytes.fromhex('f395080eb08c080ee882080ea2770023405900239588070e'),
        0x0E088CB0: bytes.fromhex('0090d0030020a1070040420f00d01213'),
        0x0E0788CA: bytes.fromhex('2946032003f0bbfc'),
        0x0E07C248: bytes.fromhex('07b50a4b1b7973b140f60113cdf802108df80600'),
    })
GLOBAL_CLOCK_RECEIVER = dict(
    mhz=320, init=0x0E0B8870, device=0x0E0C3E48, table=0x0E0C43C4,
    boot=0x0E0B88A8, request=0x0E0BB6D4,
    ipc_state=0x23007804, ipc_send=0x0E0BB988,
    notify=0x0E0C1EE8, wait=0x0E0BC1C0, wait_scheduler=0x0E0BC978,
    manager_init=0x0E0BE3E0, memset=0x0E0C3752,
    preimages={
        0x0E0C3E48: bytes.fromhex('984b0c0ec4430c0ee83e0c0ebe3e0023c027002371880b0e'),
        0x0E0C43C4: bytes.fromhex('0090d0030020a1070040420f00d01213'),
        0x0E0B88A6: bytes.fromhex('2946032002f013ff'),
        0x0E0BB6D4: bytes.fromhex('07b50a4b1b7973b140f60113cdf802108df80600'),
    })
RECEIVER_DATA_PACK = dict(
    source=0x0E0C6CC4, run=0x23002760, bytes=0x1B20,
    copy_site=0x0E0BCFEA, copy_preimage=bytes.fromhex('05f0e7fe'),
    native_startup=0x0E0BCFE0,
    startup_preimage=bytes.fromhex(
        '0848094a08b5121a084905f0e7fe0848084a0949121a05f0e1febde8084006f099bb'),
    code_copy=(0x0E0C4D04, 0x230007A0, 0x1FC0),
    executable_guards=(
        (0x0E0C4260, bytes.fromhex('030000006c2c0023')),
        (0x0E0C71D0, bytes.fromhex(
            '0000000e294b0c0e02000000e0ff1f0e'
            '00000023314b0c0e21000000e0ff0223'
            '0000702f384b0c0e41000000e0ff732f')),
        (0x0E0C422C, bytes.fromhex('194b0c0e0030c12f0004000008000000')),
        (0x0E0B5638, bytes.fromhex('014b0360012070472c420c0e')),
        (0x0E0B5CB8, bytes.fromhex(
            '10b50c7a0b6804f01f0223f01f031a43cb68640923f01f030549'
            '43ea440343f00103c1f89800c1f89c20c1f8a03010bd')),
        (0x0E0B5F50, bytes.fromhex(
            'f0b54149414cd1f890302568c3f307239d4287b075d80020fff782ff'
            '3c4bc1f8c030854216d13b4c01a82570fff75cfb00250646384fae4213d1'
            '002023783249d1f89020c2f30722934254dbfff75cff00202fe0616801eb0011'
            'fff785fe0130dfe70199280101eb0513da683a40b2f5001f21d0b2f5800f2bd0'
            'b2f5801f38d15a689b680958013b22f01f0003440120844623f01f03'
            '40ea4c10cde902218df8100002a920780593fff778fe00281dda6ff01500'
            '07b0f0bd5a689b680958013b22f01f0003444ff0020c012023f01f03e1e7'
            '5a689b680958013b22f01f0003444ff0000c022023f01f03d4e7'
            '23780133237001359fe7c1f89830c1f8a00001339ee74ff0ff30d5e7')),
        (0x0E0B5E58, bytes.fromhex('0522044bc3f89420bff34f8fbff36f8f7047')),
        (0x0E0B6058, bytes.fromhex('00ed00e060420c0eaaff4400f17b00230000f0ff')),
    ))
MOUSE_STARTUP_COPY = dict(
    source=RAM_DATA_SRC, run=RAM_DATA_RUN, bytes=RAM_DATA_LEN,
    copy_site=0x0E07DD32, copy_preimage=bytes.fromhex('06f08dfc'),
    native_startup=0x0E07DD28,
    startup_preimage=bytes.fromhex(
        '0848094a08b5121a084906f08dfc0848084a0949121a06f087fcbde8084007f099b9'),
    code_copy=(RAM_SRC, RAM_RUN, RAM_LEN),
    mram_mpu_descriptor=0x0E08E900,
    executable_guards=(
        (0x0E088AD4, bytes.fromhex('030000008c5d0023')),
        (0x0E08E900, bytes.fromhex(
            '0000000e7995080e02000000e0ff1f0e'
            '000000238195080e21000000e0ff0223'
            '0000702f8895080e41000000e0ff732f')),
        (0x0E088A50, bytes.fromhex(
            'cc94080e0000082f0004000008000000'
            'dc94080e00e8c02f0010000008000000'
            'ec94080e0030c12f0003000008000000'
            'fc94080e0033c12f0001000008000000')),
        (0x0E074624, bytes.fromhex('014b036004207047508a080e')),
        (0x0E075358, bytes.fromhex(
            '10b50c7a0b6804f01f0223f01f031a43cb68640923f01f030549'
            '43ea440343f00103c1f89800c1f89c20c1f8a03010bd')),
        (0x0E0755F0, bytes.fromhex(
            'f0b54149414cd1f890302568c3f307239d4287b075d80020fff782ff'
            '3c4bc1f8c030854216d13b4c01a82570fff702f800250646384fae4213d1'
            '002023783249d1f89020c2f30722934254dbfff75cff00202fe0616801eb0011'
            'fff785fe0130dfe70199280101eb0513da683a40b2f5001f21d0b2f5800f2bd0'
            'b2f5801f38d15a689b680958013b22f01f0003440120844623f01f03'
            '40ea4c10cde902218df8100002a920780593fff778fe00281dda6ff01500'
            '07b0f0bd5a689b680958013b22f01f0003444ff0020c012023f01f03e1e7'
            '5a689b680958013b22f01f0003444ff0000c022023f01f03d4e7'
            '23780133237001359fe7c1f89830c1f8a00001339ee74ff0ff30d5e7')),
        (0x0E0754F8, bytes.fromhex('0522044bc3f89420bff34f8fbff36f8f7047')),
        (0x0E0756F8, bytes.fromhex('00ed00e0d48a080eaaff440062e000230000f0ff')),
    ))
RECEIVER_CONTEXT = dict(
    pointer=0x23006F85, thread=0x0E0C4EF0, thread_runtime=0x2300098C,
    thread_preimage=bytes.fromhex('2de9ff41574fdff86081'),
    allocate=0x0E0C6C5C, fifo=0x230040C4, native_flag=0x230078E7,
    allocate_native=0x0E0BD470, allocate_os=0x0E0C36F6,
    heap=0x23003F84, heap_callback=0x0E0BDE2E,
    allocate_native_preimage=bytes.fromhex('02460021014b024806f03db9'),
    allocate_os_preimage=bytes.fromhex('0432'),
    heap_start=0x23012240, heap_end=0x23014240,
    heap_descriptor=0x0E0C84E8,
    heap_preimage=bytes.fromhex('000000004022012300200000'))
RECEIVER_FINE = dict(
    radio_site=0x0E0C6424, radio_continue=0x23001EEC,
    coarse_site=0x0E0C6738, coarse_continue=0x230021D8,
    coarse_capture=0x23007B8B,
    link_site=0x0E0C652E, link_continue=0x23001FD6,
    sof_stop_veneer=0x0E0C6C04,
    sof_start_native=0x0E0B4A64, sof_stop_native=0x0E0B4ABC,
    configure_site=0x0E0B2E72, configure_continue=0x0E0B2E82,
    packet=0x23006530, work_init=0x0E0C31BE, work_submit=0x0E0BC484,
    grtc=0x5F99C770, usb_pending=0xE000E210, usb_active=0xE000E310,
    usb_bit=0x40, gintsts=0x2F700014, sof_bit=8,
    radio_state=0x2300665C, connected=0x23006660, header_offset=0x10A,
    pending=0x23007BE6, byte=0x23007BE5, seq=0x23007BDE,
    hits=0x23007BE4, rate=0x23007BE7,
    clock_device=0x0E0C3AC8, clock_request=0x0E0C222E,
    clock_release=0x0E0C2218, clock_manager=0x0E0C21C8,
    clock_cancel=0x0E0BE55E,
    rf_stop_tail=0x0E0C5610, rf_stop_tail_native=0x0E0C558C,
    rf_stop_native=0x0E0C55A8, irq_enable=0x0E0B5AE8, irq_disable=0x0E0B5B04,
    rf_resume_gate=0x2300665C,
    rf_resume_site=0x0E0C594C, rf_resume_native=0x0E0C57D8,
    radio_base=0x5302C000, radio_state_reg=0x5302C520,
    radio_end=0x5302C218, radio_address=0x5302C20C,
    radio_short=0x5302C400, dppi_enabled=0x53022500,
    radio_irq_enabled=0xE000E104, radio_irq_active=0xE000E304,
    radio_irq_clear=0xE000E284, radio_irq_bit=0x1000,
    preimages={
        0x0E0C6424: bytes.fromhex('844b1b78'),
        0x0E0C6738: bytes.fromhex('2b4a1378'),
        0x0E0C652E: bytes.fromhex('534b1b78802b01d100f07dfb'),
        0x0E0C6C04: bytes.fromhex('5ff800f0bd4a0b0e'),
        0x0E0B2E72: bytes.fromhex('2379022b'),
        0x0E0C31BE: bytes.fromhex('38b504460d461022002100f0c3fa656038bd'),
        0x0E0BC484: bytes.fromhex('0146014806f0c4be50550023'),
        0x0E0C3AC8: bytes.fromhex('a14b0c0ee0430c0e483f0c0ec03e0023d07200234d890b0e'),
        0x0E0C222E: bytes.fromhex('10b51446fff7c9ff20b1'),
        0x0E0C2218: bytes.fromhex('08b5fff7d5ff18b1bde80840'),
        0x0E0C21C8: bytes.fromhex('10b5044611b900691c3010bd'),
        0x0E0BE55E: bytes.fromhex('38b5a8b1a1b1eff31185'),
        0x0E0C562C: bytes.fromhex('10b50c4c204601f043fb80b1fff7b6ff00214ff48033084884f88911636001f0e3fa0121054801f0dffa084610bd0320fce7'),
        0x0E0C5610: bytes.fromhex('fff7bcbf'),
        0x0E0C594C: bytes.fromhex('fff744ff'),
        0x0E0C558C: bytes.fromhex('0122054bc3f808250222c3f808250422c3f808257047'),
        0x0E0C55A8: bytes.fromhex(
            '10b5282001f052fb4ff48073174c2c20c4f8843101f04afb4ff4805300220121c4f88431'
            '124b5960d960c3f84c21c3f84021c3f84821c3f84421c3f85021c3f85825c3f85425'
            'c3f85025c3f84c25c3f84825c3f84425c3f8402503f58043c3f800241961bde81040'
            'fff7bcbf'),
        0x0E0C57D8: bytes.fromhex(
            '2de9f843444d284601f06cfa002864d0ab79002b61d04ff480730026eb803f4bdff8fc80'
            '1e703f4b3f4c1e703f4b88f800601e703e4bdff8fc901e7005f18903c4f8d03e4ff47a73'
            'a9f80030fff7fefd2b7a394a394f002b41d001231670c4f83c6ec4f8403e0323c4f81037'
            '98f80030334ad35c4ff4fa62c4f80837314bc3f84c25d3f84c250124143ac3f848250222'
            '2d4b2c20c3f804250422c3f80445c3f8042501f0bbf9204b264ed3f80024282022f00102'
            'c3f800245c6085f8894101f0adf9f46034602b7a23b37b6a03b19847012333640023'
            'c6f84035bde8f8833b69c4f8303e01231370c4f83c3e0223c4f8403e1c23c4f81037'
            '144b98f800201978134b03eb41039b5cc4f80837b9f800200c4bb4e77b69d9e7'),
    })
MOTION_IRQ_PRIORITY = dict(
    helper=0x0E075178, level=4, read_irq=418, read_site=0x0E06D106,
    read_call=0x0E06D10E, read_init=REPORT_TIMER_INIT,
    read_connected=0x2300A63C, read_connected_bytes=4,
    spi_irq=421, spi_call=0x0E06CCDE, spi_init=0x0E06CBD4,
    spi_connected=0x2300A628, spi_device=0x23005B64,
    spi_services=(0x0E06CB20, 0x0E07F680, 0x0E07F698, 0x0E07F6B0),
    read_size=0x7E, spi_size=0x134,
    preimages={
        0x0E06D106: bytes.fromhex('6ff00301'),
        0x0E06D10E: bytes.fromhex('08f033f8'),
        0x0E06CCDE: bytes.fromhex('08f04bfa'),
        0x0E06CCC0: bytes.fromhex('0421c3f8b0250722c3f80413'),
        0x0E075178: bytes.fromhex('00b2d30758bf0b310028acbf00f16040064b4fea4111c9b2abbf00f5614000f00f0080f8001319547047'),
    })
# Reserved heap span retains the established clock/plock/CHAN layout.
CLICK_OFFSET, CLICK_BYTES = 28, 288
# Optional channel diagnostics follow optical state in the same owned heap block.
CHAN_OFFSET, CHAN_BYTES = 316, 28
CHAN_ACK_SITE, CHAN_MISS_SITE = 0x230025CA, 0x2300328A
CHAN_IRQ, CHAN_FAST_TX_FLAG = 0x230022EC, 0x2300D55A
# Compatibility name; this is a fast-transmit flag, never a received ACK.
CHAN_ACK_FLAG = CHAN_FAST_TX_FLAG
CHAN_SLOT_END = 0x23003254
CHAN_FLAG, CHAN_HOPS, CHAN_FREQUENCY = 0x2300D6EA, 0x2300D6F1, 0x5302C708
# Connected native hop transition; r1 is the counter cleared at a due hop.
HOP_ROTATION = dict(entry=0x230032B8, end=0x230032E0, index=0x2300CAE4,
                    registers=(('r1', 0x2300BF80),), setter=0x23002134,
                    preimage=bytes.fromhex('002305227e480b6083780133b3fbf2f202eb82029b1a'
                                           '83707a48028801320280794ad05cfef72aff'))
CHAN_PREIMAGES = {
    CHAN_ACK_SITE: bytes.fromhex('0122864b1a7008230a78'),
    CHAN_MISS_SITE: bytes.fromhex('0222874b8849c3f80425'),
}
CLICK_SAMPLE_SITE, CLICK_SAMPLE_CONTINUE = 0x23001AB0, 0x23001ABA
CLICK_BRIDGE, CLICK_BRIDGE_CONTINUE = 0x230019E0, 0x230019EA
CLICK_TIMERS = (0x0E0690EC, 0x0E06913C)
CLICK_DESCRIPTOR_PTRS = (0x2300A4E8, 0x2300A4E4)
CLICK_DESCRIPTORS, CLICK_CACHES = (0x23006721, 0x23006728), (0x23006712, 0x23006711)
CLICK_NATIVE_STATE, CLICK_BINDINGS, CLICK_SELECTOR = 0x2300CB09, 0x2300CBCA, 0x2300D213
CLICK_DISPATCH, CLICK_FAST = 0x23001C78, 0x2300389C
# Stock optical fast report merges the native macro/synthetic button owner.
CLICK_FAST_BUTTONS = 0x2300BD54
CLICK_NATIVE_QUEUE = 0x2300A524
CLICK_TIMER, CLICK_EGU = 0x5F9B2000, 0x53025000
CLICK_BINDING_COPIES = (0x0E06FB3C, 0x0E070BC2)
CLICK_STOP = 0x0E0695A0
CLICK_PREIMAGES = {
    CLICK_SAMPLE_SITE: bytes.fromhex('9df806205a4b02f0ff01'),
    CLICK_BRIDGE: bytes.fromhex('70b591f906308e79002b'),
    0x0E0690EC: bytes.fromhex('70b50f4b'),
    0x0E06913C: bytes.fromhex('70b50f4b'),
    0x0E06FB3C: bytes.fromhex('17f050fe'),
    0x0E070BC2: bytes.fromhex('16f00dfe'),
    CLICK_STOP: bytes.fromhex('08b54ff4d970'),
}
FRAME_BUFFER = 0x2300D4C6
TX_BUFFER, DMA_BUFFER = RADIO_STATE + 0xC6, RADIO_STATE + 0x146
FRAME_NATIVE, FRAME_POP_SITE, QUEUE_POP = 0x230030F0, 0x23003180, 0x23003A8C
FRAME_FRAGMENT = dict(site=0x23003102, pending=0x2300D54A, active=0x2300D54C,
                      normal=0x2300312A, resume=0x2300310C, ack=0x2300D549,
                      original=bytes.fromhex('434f3e7886b92246a11c'))
FRAME_POP_PREIMAGE = bytes.fromhex('0deb020100f082fc')
MOTION_ACC_X, MOTION_ACC_Y = 0x2300CAD6, 0x2300CAD4
MOTION_MACRO_Y = 0x2300CACC
RADIO_FRAME_PENDING, RADIO_MEMCPY = 0x2300D54B, 0x230057A0
# Native heap pointers are 0x230xxxxx; upper nibble of stored byte 2 is free.
MOTION_STATE = SNAPSHOT_POINTER + 2
MOTION_CALLBACK, MOTION_SAMPLE = 0x2300CA5C, 0x2300CAF0
MOTION_DONE_QUEUE, TRANSPORT_STATE = 0x2300C95C, 0x2300D21E
MOTION_DONE_INIT, MOTION_MSGQ_INIT = 0x0E07E926, 0x0E0847DE
MOTION_DONE_BUFFER = ADV_RAM + 64
MOTION_DONE_CAPACITY, MOTION_SAMPLE_BYTES = 8, 6
MOTION_QUEUE_GUARDS = {
    0x0E07E926: '082304223049304805f056ff',
    0x0E07E9EC: '84c90023',
    0x0E07E646: 'ff230d4c019300220023204601a908f088fc',
    0x0E07E658: '08b9',
    0x0E07E684: '73b5084e084d094c',
    0x0E07E696: '01a9fef7a4fa',
    0x0E07E6A2: '20469847f1e7',
    0x0E071B00: '664b5b6833b1d3f843301bb112b0bde8f0411847',
}
MOTION_POST_SITE, MOTION_POST = 0x0E07E654, 0x0E086F68
MOTION_NATIVE, REPORT_NATIVE = 0x0E071DC0, 0x0E071AE0
REPORT_DRIVER, REPORT_DRIVER_TABLE, SENSOR_TICK = 0x2300BE14, 0x0E089769, 0x0E07E6DC
SENSOR_TICK_POINTER = 0x0E0897AC
SENSOR_TICK_LDA = ((0x0E07E6E8, bytes.fromhex('d3e8af3f'), 'ldr.w r3,[r3]'),
                   (0x0E07E6F0, bytes.fromhex('d3e8af4f'), 'ldr.w r4,[r3]'))
REPORT_SITE = 0x0E06D0B6
MOTION_POST_PREIMAGE = bytes.fromhex('08f088fc')
REPORT_PREIMAGE = bytes.fromhex('04f013fd')
# The native motion callback converges here after its accumulator/wheel
# mutation. Capture lift before releasing ownership of the shared sample.
MOTION_TAIL_SITE = 0x0E071E48
MOTION_TAIL_PREIMAGE = bytes.fromhex('6b78002b')
SENSOR_QUEUE, SENSOR_READY = 0x2300C9A4, 0x2300E07E
SENSOR_REINIT = 0x0E07EA30
SENSOR_REINIT_PREIMAGE = bytes.fromhex('38b5fff7b1fe0446')
SENSOR_POST = MOTION_POST
NATIVE_SETTING_WORKER_SPANS = ((0x0E07ECE4, 40), (0x0E07EC86, 4))
SENSOR_WORKER = dict(
    wait=0x0E07CBE4, entry=0x0E07EAD0,
    release=0x0E086F6C, release_site=0x0E07EC1A,
    release_args=(0x2300CA64, 0), sleep=0x0E07E2E8)
SENSOR_LINK = dict(transport=TRANSPORT_STATE, wired=0x2300D21F, wired_mode=0x2300D20F)
WIRED_MOUSE_USB = dict(
    native_8k=115,
    dev=0x0E088038, hw=0x2F700000, ctx_offset=172, desc=(0x230068A8,0x230068AF),
    hid=0x0E088010, busy=0x2300BE20, usb_mode=0x2300D20F,
    make=0x0E06D370, queue=0x2300A8C4, pump=0x0E06D6B8,
    hid_write=0x0E06DD08, submit=0x0E0818FA, staged=0x2300CCF0,
    complete=0x0E06D5B4, complete_cb=0x0E07F7FA, complete_table=0x0E0889CC,
    exchange=0x0E07F6EA, arm=0x0E07710C, arm_ctl=0x0E07725A, fifo=0x0E0772DC,
    irq=0x0E077DA0, irq_ack=0x0E077DBA, irq_end=0x0E077DE8, int_mask_sp=12,
    sof=0x0E077B32, sof_store=0x0E077B44, sof_ctx_sp=8, remaining=0x0E077E98,
    partial=0x0E077EC0, remaining_bytes='138a8bb9', report_irq=0x0E06D09C, report_end=0x0E06D0BA,
    set_bit=0x0E082392, flags=0x0E082356, clear=0x0E0821FE,
    guards={0x0E07725A:'c8f80059',0x0E0772DC:'c9f80050',0x0E077DBA:'c3f80899',
            0x0E077AB0:'88383c80',0x0E077A76:'0e4b3846ab61',
            0x0E077B32:'0823019a20465361d2f80838029ac3f30d23'})
# The single remaining byte in queue2's proven unused tail, before queue3.
SMOOTHING_STATE = ADV_RAM + ADV_BYTES
# Native profile storage is exactly [1A7000,1A72C0); extension records occupy
# the next aligned 16 bytes. No page erase: native driver copies aligned spans.
ADV_STORAGE_OFFSET, ADV_STORAGE_BYTES = 0x1A72C0, 16
ADV_STORAGE = 0x0E000000 + ADV_STORAGE_OFFSET
STORAGE_WRITE, SETTINGS_LOAD = 0x0E072628, 0x0E072990
STORAGE_LOAD_HOOK = 0x0E06DA86
SET_SENSOR_MODE = 0x0E07E568
STORAGE_WRITE_PREIMAGE = bytes.fromhex('30b4134604460448826855680a46ac46214630bc6047')
STORAGE_DRIVER, STORAGE_DRIVER_BYTES = 0x0E083980, bytes.fromhex(
    '0846b0f5001f114610b51a4610d2c0f500139a420cd800f1606042ea0004'
    '14f00f0405d103f01cffbff35f8f204610bd6ff01500fbe7')
FLASH_RECIPES = (0x0E0850B2, 0x0E08550A, 0x0E085962, 0x0E085DBA,
                 0x0E086212, 0x0E08666A, 0x0E086AC6)
RECIPE_SIZES = (0x458, 0x458, 0x458, 0x458, 0x458, 0x45C, 0x45C)
MOTION_PRIORITY_FIXTURE = dict(
    kind='thorn', send=0x0E0879D8, qinit=0x0E073F0C, qraw=0x230039B8,
    qbase=RADIO_QUEUE0, stride=298, header=10, last=0x2300D55C,
    packet=0x23025020, frame=RADIO_STATE + 6, delta=(11, -3),
    motion_entry=0x0E07E600, motion_raw=0x23025000,
    done_start=0x0E07E684, done_end=0x0E07E6A6,
    radio_level=1, button_level=7, optical_level=5,
    fast_status=0x5302C520, fast_period=0x2300CAEE, fast_capture=0x5302855C,
    fast_base=0x2300D54B, fast_bytes=0x1B0)

MOUSE_QUEUE_PUBLISH = dict(
    site=0x230039E0, memcpy=0x230057A0, original=bytes.fromhex(
        '0c2095f802c007f10a0310fb0c30204401f0d6feab782a790133dbb29a4298bf'
        '0023ea78ab709a4204bf0123e355002309fb06446370'))

BUTTON_RESYNC = dict(
    physical=0x2300BE30, synthetic=CLICK_FAST_BUTTONS, fast=0x2300D55D,
    transport=TRANSPORT_STATE, native_pop=QUEUE_POP,
    send_case=0x23002D6A, frame=0x23003140, up=0x23002690, down=0x2300220C,
    up_io=0x5302C000, frame_empty=0x23003162, mirror=0x23003230, published=0x2300D55F,
    guards={
        0x23002D6A: '1a4d8a782b789a4208d0',
        0x23003140: '012200200df1030100f0a0fc074640b1334a9df80330117803f01f03994218bf1370',
        0x23003230: '034b1b781bb1034b00f01f001870704760d500235fd50023',
        0x23003A8C: 'f8b505464ff4957707fb05f3104e0846f4186178d1b9',
        0x23003AD6: 'f8bd0020fce7',
        0x23002690: '012553496570c1f81037',
        0x2300220C: 'e570217184f886116170',
        0x23001CA2: 'dff8d4a100fa04f4dae8ef3f2343cae8e23f002af8d1',
        0x0E06AF5A: '1a4fd7e8ef2f1a40c7e8e12f0029f8d1',
        0x0E06E98A: '354bd3e8af3f2e4ad2e8af2f1343',
    })


def flash_source(address):
    return RAM_SRC + address - RAM_RUN if RAM_RUN <= address < RAM_RUN + RAM_LEN else address
