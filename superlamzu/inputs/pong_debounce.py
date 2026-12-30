"""SLZ1 debounce backed by the PONG Mouse's native click profiles."""

from superlamzu.config import protocol as P
from superlamzu.platforms.thumb import addr

PROFILES = 0x230080C0
ACTIVE_PROFILE = PROFILES + 4
PROFILE_STRIDE = 224
PROFILE_DB = PROFILES + 7
RELOAD_DB = 0x0E06A674
SCHEDULE_SAVE = 0x0E070AEC


def command_lines(*, profiles=PROFILES, reload_db=RELOAD_DB, schedule_save=SCHEDULE_SAVE):
    """Handle op1 in the native configuration worker's shared SLZ1 dispatcher."""
    fields = len(P.DB_NAMES)
    write_fields = [line for i in range(fields) for line in
                    (f"ldrb r0,[r4,#{8 + i}]", f"strb r0,[r5,#{i}]")]
    read_fields = [line for i in range(fields) for line in
                   (f"ldrb r0,[r5,#{i}]", f"strb r0,[r4,#{7 + i}]")]
    return [
        "debounce:", "ldrb r0,[r4,#5]", f"cmp r0,#{P.GET}", "beq db_get",
        f"cmp r0,#{P.SET}", "bne.w legacy", f"cmp r3,#{2 + fields}", "bne.w bad",
        "b db_profile", "db_get:", "cmp r3,#2", "bne.w bad",
        "db_profile:", "ldrb r1,[r4,#6]", "subs r1,#1", "cmp r1,#2", "bhi.w bad",
        "push {r5-r7,lr}", "mov r7,r0", f"movs r2,#{PROFILE_STRIDE}", "muls r2,r1",
        f"ldr r5,={profiles + 7:#x}", "add r5,r2",
        # The native reload only copies bytes. Publish it atomically against
        # optical callbacks without extending the mask into deferred saving.
        ".hword 0xf3ef,0x8610", "cpsid i", f"cmp r7,#{P.GET}", "beq db_reply",
        *write_fields, f"ldr r0,={profiles + 4:#x}", "ldrb r0,[r0]", "cmp r0,r1",
        "bne db_reply", *addr("r12", reload_db | 1), "blx r12",
        "db_reply:", *read_fields, ".hword 0xf386,0x8810",
        f"cmp r7,#{P.GET}", "beq db_done", "movs r0,#8", "movs r1,#0",
        *addr("r12", schedule_save | 1), "blx r12",
        "db_done:", f"movs r0,#{1 + fields}", "strb r0,[r4,#3]",
        "pop.w {r5-r7,lr}", "pop {r0-r4,pc}",
    ]


_PROFILE_BYTES = 688
_FACTORY_PROFILES = 0x0E085810
_LIVE_DB = 0x2300B723
_SCAN_MODE = PROFILES + 0xE5
_SAVE_FLAGS = 0x2300A980
_SAVE_DELAY, _SAVE_WORK = 0x0E07B4AC, 0x23009300
_SAVE_PROFILE, _LOAD_PROFILE = 0x0E070950, 0x0E070C20
_PROFILE_OFFSET = 0x1A7000
_BACKEND_READ, _BACKEND_WRITE = 0x0E081BAA, 0x0E081BD0
_BACKEND_DEVICE, _CRC = 0x0E0854D0, 0x0E07D9EE
_GLOBAL_SETTINGS = 0x23008370


def _reply(command, profile, values):
    # Native Feature GET returns the entire mailbox, including the unused tail.
    tail = (values[-1],) if command == P.SET else ()
    return bytes((0xA1, 0, 0, 5, P.GROUP, command, profile, *values, *tail)).ljust(64, b"\0")


def _fixture(cpu, stock):
    from superlamzu.sensors.pong_policy import _FeatureReplay

    cpu.uc.mem_write(PROFILES, stock.get(_FACTORY_PROFILES, _PROFILE_BYTES))
    scheduled = []

    def schedule(c):
        scheduled.append(tuple(c.reg(r) for r in ("r0", "r1", "r2", "r3", "primask", "basepri")))
        return 1

    cpu.stub(_SAVE_DELAY, effect=schedule)
    return _FeatureReplay(cpu), scheduled


def _verify_profiles(cpu, original):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

    board, scheduled = _fixture(cpu, original)
    expected = bytearray(original.get(_FACTORY_PROFILES, _PROFILE_BYTES))
    values = ((0, 255, 3, 254), (255, 1, 100, 0), (13, 17, 23, 29))
    for active in range(P.PROFILE_COUNT):
        cpu.uc.mem_write(ACTIVE_PROFILE, bytes((active,)))
        expected[ACTIVE_PROFILE - PROFILES] = active
        cpu.run(RELOAD_DB)
        for profile, fields in enumerate(values, 1):
            offset = PROFILE_DB - PROFILES + (profile - 1) * PROFILE_STRIDE
            if active == 0:
                assert board.exchange(P.GET, (profile, P.DEBOUNCE)) == _reply(P.GET, profile, P.DB_FACTORY)
            value = bytes((item + active) & 0xFF for item in fields)
            old_live = bytes(cpu.uc.mem_read(_LIVE_DB, 6))
            expected[offset:offset + 4] = value
            assert board.exchange(P.SET, (profile, P.DEBOUNCE, *value)) == _reply(P.SET, profile, value)
            assert bytes(cpu.uc.mem_read(PROFILES, _PROFILE_BYTES)) == expected
            expected_live = value + old_live[4:] if profile == active + 1 else old_live
            assert bytes(cpu.uc.mem_read(_LIVE_DB, 6)) == expected_live
            assert board.exchange(P.GET, (profile, P.DEBOUNCE)) == _reply(P.GET, profile, value)
    assert scheduled == [(_SAVE_WORK - 0xE0, _SAVE_WORK, 18750, 0, 0, 0)] * 9
    assert cpu.u32(_SAVE_FLAGS) == 4

    cpu.uc.mem_write(ACTIVE_PROFILE, b"\0")
    value = (7, 11, 19, 23)
    for scan_mode in (1, 2, 0):
        cpu.uc.mem_write(_SCAN_MODE, bytes((scan_mode,)))
        assert board.exchange(P.SET, (1, P.DEBOUNCE, *value)) == _reply(P.SET, 1, value)
        assert bytes(cpu.uc.mem_read(_LIVE_DB, 4)) == bytes((0, *value[1:]) if scan_mode else value)
        assert cpu.byte(_SCAN_MODE) == scan_mode
        assert board.exchange(P.GET, (1, P.DEBOUNCE)) == _reply(P.GET, 1, value)

    writes, save_masks = [], []
    cpu.add_hook(UC_HOOK_MEM_WRITE, lambda _uc, _kind, address, size, *_:
                 writes.append((address, size, cpu.reg("primask"))),
                 begin=_LIVE_DB, end=_LIVE_DB + 5)
    cpu.add_hook(UC_HOOK_CODE, lambda *_: save_masks.append(cpu.reg("primask")),
                 begin=SCHEDULE_SAVE, end=SCHEDULE_SAVE)
    for primask in (0, 1):
        cpu.setreg("primask", primask)
        assert board.exchange(P.SET, (1, P.DEBOUNCE, *value)) == _reply(P.SET, 1, value)
        assert cpu.reg("primask") == primask
    assert save_masks == [0, 1]
    assert sorted(writes) == [(address, 1, 1) for address in range(_LIVE_DB, _LIVE_DB + 6)
                              for _ in range(2)]


def _verify_admission(cpu, original):
    from superlamzu.sensors.pong_policy import MAILBOX_BUSY, _packet

    board, scheduled = _fixture(cpu, original)
    cpu.run(RELOAD_DB)
    profile = bytes(cpu.uc.mem_read(PROFILES, _PROFILE_BYTES))
    live = bytes(cpu.uc.mem_read(_LIVE_DB, 6))
    bad = (
        (P.GET, (0, P.DEBOUNCE)), (P.GET, (4, P.DEBOUNCE)),
        (P.GET, (255, P.DEBOUNCE)), (P.GET, (1, P.DEBOUNCE, 0)),
        (P.SET, (0, P.DEBOUNCE, 1, 2, 3, 4)), (P.SET, (4, P.DEBOUNCE, 1, 2, 3, 4)),
        (P.SET, (1, P.DEBOUNCE, 1, 2, 3)), (P.SET, (1, P.DEBOUNCE, 1, 2, 3, 4, 5)),
    )
    for command, payload in bad:
        assert board.exchange(command, payload) == b"\xA2" + _packet(command, payload)[1:]
        assert bytes(cpu.uc.mem_read(PROFILES, _PROFILE_BYTES)) == profile
        assert bytes(cpu.uc.mem_read(_LIVE_DB, 6)) == live
    good = _packet(P.SET, (1, P.DEBOUNCE, 1, 2, 3, 4))
    for transport in (dict(target=1), dict(target=2), dict(target=3), dict(length=59)):
        assert board.receive(_packet(P.SET, good[6:12], **transport)) == 0
        assert not cpu.byte(MAILBOX_BUSY) and not board.notified
    assert board.receive(good, count=63) == (-134 & 0xFFFFFFFF)
    assert not cpu.byte(MAILBOX_BUSY) and not board.notified
    assert bytes(cpu.uc.mem_read(PROFILES, _PROFILE_BYTES)) == profile
    assert bytes(cpu.uc.mem_read(_LIVE_DB, 6)) == live
    assert not scheduled and not cpu.u32(_SAVE_FLAGS)
    return len(bad), 5


def _native_replies(cpu, original):
    board, scheduled = _fixture(cpu, original)
    cpu.stub(0x0E07CACC)  # Native diagnostic sensor request service.
    results = [
        board.exchange(0x08, (1, 13), group=0),
        board.exchange(0x88, (1, 0), group=0),
        board.exchange(P.GET, (), length=0),
    ]
    assert results[1][6:8] == bytes((1, 13)) and results[2][3] == 10
    assert len(scheduled) == 1
    return results


def _verify_click(cpu, original, speed_click):
    from superlamzu.targets.pong_zero import mouse_runtime
    from .pong_native_checks import BUTTON_SETTLE, CHANNELS, DESCRIPTORS, MAP_BUFFER, MAP_INIT, MAP_QUEUE

    board, scheduled = _fixture(cpu, original)
    cpu.uc.mem_write(_SCAN_MODE, bytes((speed_click,)))
    pre, post, plock, relock = values = (7, 11, 19, 23)
    assert board.exchange(P.SET, (1, P.DEBOUNCE, *values)) == _reply(P.SET, 1, values)
    scheduled.clear()

    edge, expire = mouse_runtime(0x0E086D0C), mouse_runtime(0x0E086E38)
    key, descriptor, state = 1, CHANNELS, BUTTON_SETTLE + 12
    bitmap = 0x2300B5B4
    # Start at the native click callback boundary with a bound, released key.
    cpu.run(MAP_INIT, MAP_QUEUE, MAP_BUFFER, 10, 7)
    cpu.put32(DESCRIPTORS, descriptor)
    cpu.uc.mem_write(descriptor + 6, bytes((key,)))
    cpu.uc.mem_write(state, b"\1")

    if speed_click:
        assert cpu.run(edge, key, 0) == 1
    else:
        assert cpu.run(edge, key, 0) == 5
        assert cpu.uc.mem_read(MAP_BUFFER, 10) == bytes(10) and not cpu.byte(bitmap)
        assert cpu.run(expire, key, 0) == 1
    assert cpu.uc.mem_read(MAP_BUFFER, 4) == bytes((1, 0, key, 0))
    assert cpu.byte(bitmap) == 1 << key
    assert cpu.run(edge, key, 1) == 3  # PLOCK prevents early release.
    assert cpu.run(expire, key, 0) == 3
    assert cpu.run(edge, key, 1) == 4
    assert cpu.uc.mem_read(MAP_BUFFER + 10, 10) == bytes(10)
    assert cpu.run(expire, key, 1) == 2
    assert cpu.uc.mem_read(MAP_BUFFER + 10, 4) == bytes((0, 0, key, 0))
    assert not cpu.byte(bitmap)
    assert cpu.run(edge, key, 0) == 3  # RELOCK prevents early press.
    assert cpu.run(expire, key, 1) == 4

    phases = (plock, post, relock) if speed_click else (pre, plock, post, relock)
    assert scheduled == [(0x23008470, 0x230085B0, (31250 * ms + 999) // 1000, 0, 0, 0)
                         for ms in phases]


def _verify_persistence(candidate, original):
    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_policy import _FeatureReplay, replay_layout

    values = ((3, 5, 7, 9), (1, 0, 100, 255), (60, 64, 68, 72))
    with Arm(candidate, layout=replay_layout()) as cpu:
        board, _ = _fixture(cpu, original)
        for profile, fields in enumerate(values, 1):
            assert board.exchange(P.SET, (profile, P.DEBOUNCE, *fields)) == _reply(P.SET, profile, fields)
        saved = None

        def store(c):
            nonlocal saved
            assert tuple(c.reg(r) for r in ("r0", "r1", "r2", "r3")) == (
                _BACKEND_DEVICE, _PROFILE_OFFSET, PROFILES, _PROFILE_BYTES)
            assert (c.reg("primask"), c.reg("basepri")) == (0, 0)
            saved = bytes(c.uc.mem_read(PROFILES, _PROFILE_BYTES))

        cpu.stub(_BACKEND_WRITE, effect=store)
        cpu.run(_SAVE_PROFILE)
        assert saved is not None and int.from_bytes(saved[:2], "little") == _PROFILE_BYTES
        assert int.from_bytes(saved[0x2A6:0x2A8], "little") == cpu.run(_CRC, PROFILES, 169, 0)

    for corrupt in (False, True):
        with Arm(candidate, layout=replay_layout()) as cpu:
            board = _FeatureReplay(cpu)
            global_settings = bytearray(80)
            global_settings[:2] = b"\x50\0"
            cpu.uc.mem_write(_GLOBAL_SETTINGS, bytes(global_settings))
            crc = cpu.run(_CRC, _GLOBAL_SETTINGS, 17, 0)
            global_settings[0x46:0x48] = crc.to_bytes(2, "little")
            restored = bytearray(saved)
            if corrupt:
                restored[PROFILE_DB - PROFILES] ^= 1
            storage = {0x1A6000: bytes(global_settings), _PROFILE_OFFSET: bytes(restored)}
            reads = []

            def load(c):
                assert c.reg("r0") == _BACKEND_DEVICE
                offset = c.reg("r1")
                reads.append(offset)
                data = storage[offset]
                assert c.reg("r3") == len(data)
                c.uc.mem_write(c.reg("r2"), data)

            cpu.stub(0x0E070AB0)  # Register native deferred work scheduler.
            cpu.stub(_BACKEND_READ, effect=load)
            stop = 0x0E070C84  # Before unrelated macro loading.
            cpu.ends.add(stop)
            cpu.run(_LOAD_PROFILE, count=100000)
            assert cpu.reg("pc") == stop and reads == [0x1A6000, _PROFILE_OFFSET]
            for profile, fields in enumerate(values, 1):
                expected = P.DB_FACTORY if corrupt else fields
                cpu.uc.mem_write(ACTIVE_PROFILE, bytes((profile - 1,)))
                cpu.run(RELOAD_DB)
                assert bytes(cpu.uc.mem_read(_LIVE_DB, 4)) == bytes(expected)
                assert board.exchange(P.GET, (profile, P.DEBOUNCE)) == _reply(P.GET, profile, expected)


def verify(candidate, original, *, metadata):
    """Independently replay native USB admission, optical settings, and retention."""
    from superlamzu.inputs import pong_native_checks
    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_policy import _slz1_hooks, _verify_hooks, replay_layout

    if (metadata.get("operation"), metadata.get("profiles"), metadata.get("persistence")) != (
            P.DEBOUNCE, P.PROFILE_COUNT, "native"):
        raise ValueError("PONG debounce verification requires native profile metadata")
    _verify_hooks(candidate, original, _slz1_hooks(metadata))
    with Arm(candidate, layout=replay_layout()) as cpu:
        _verify_profiles(cpu, original)
    with Arm(candidate, layout=replay_layout()) as cpu:
        invalid, dropped = _verify_admission(cpu, original)
    native = []
    for image in (original, candidate):
        with Arm(image, layout=replay_layout()) as cpu:
            native.append(_native_replies(cpu, original))
    assert native[0] == native[1]
    for speed_click in (0, 1):
        with Arm(candidate, layout=replay_layout()) as cpu:
            _verify_click(cpu, original, speed_click)
    _verify_persistence(candidate, original)
    return dict(result="PASS", profile_pairs=9, speed_click_modes=3, invalid_commands=invalid,
                admission_rejections=dropped, native_commands=len(native[0]), mask_cases=2,
                optical_traces=2, cold_loads=2, native_input=pong_native_checks.verify(candidate, original),
                boundary="native USB worker, optical callbacks, and CRC save/load")
