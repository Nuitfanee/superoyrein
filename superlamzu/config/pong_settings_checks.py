"""Replay the exported Mouse SLZ2 command, MRAM driver and cold startup."""

from unicorn import UC_HOOK_MEM_WRITE

from superlamzu.builds.common import assemble
from superlamzu.config import pong_saved, pong_settings as S, protocol as P, saved_v10
from superlamzu.platforms.emulation import Arm
from superlamzu.platforms.thumb import call
from superlamzu.sensors import pong_fps
from superlamzu.sensors import pong_policy as M
from superlamzu.sensors.pong_policy_checks import rebuild_queues
from superlamzu.targets import pong_zero as T


MRAM = 0x0E000000
PROFILE_FLASH = MRAM + 0x1A7000
PROFILE_RAM = 0x230080C0
PROFILE_SIZE = 688
RECORD = MRAM + S.STORAGE_OFFSET
RECORD_END = RECORD + S.RECORD_SIZE
OP = (0, P.SAVE_ADVANCED)
NATIVE_SAVE, NATIVE_RESET, RESET_CALL = 0x0E070950, 0x0E0709B8, 0x0E0709F8
BACKEND_READ, BACKEND_WRITE = 0x0E081BAA, 0x0E081BD0
SCRATCH = 0x2302D000
WANTED = dict(fps=P.CUSTOM_FPS_ID, custom=(45, 12, 3), landing=2, high_dpi=3, deadzone=1, downshift=1)
RESTORED = dict(fps=P.CUSTOM_FPS_ID, custom=(27, 4, 4), landing=4, high_dpi=4, deadzone=3, downshift=0)
DOWNSHIFT_ONLY = dict(fps=P.CUSTOM_FPS_ID, custom=(27, 4, 4), downshift=1)
LANDING_ONLY = dict(landing=3)
RECIPE_REGS = ((0x0C, 0x4D), (0x18, 0x54), (0, 0x78), (0, 0x79), (0x0D, 0x4F), (6, 0x6B))


def _effect(fields):
    return fields.get("landing", 0) | fields.get("high_dpi", 0) << 3 | fields.get("deadzone", 0) << 6


def _exchange(board, cmd, args, expected):
    target = bytes((0xA1, 0, 0, len(expected), P.GROUP, cmd, *expected)).ljust(64, b"\0")
    assert board.exchange(cmd, args) == target


def _record_reply(board, cmd, args, raw, valid=1):
    _exchange(board, cmd, args, (*OP, valid, *raw))


def _reject(board, command, args):
    assert board.exchange(command, args) == b"\xA2" + M._packet(command, args)[1:]


def _mram(cpu, record):
    pages = ((MRAM + 0x1A6000, 0x3000), (MRAM + 0x1DB000, 0x1000))
    for address, length in pages:
        cpu.uc.mem_map(address, length)
        cpu.uc.mem_write(address, b"\xff" * length)
    cpu.uc.mem_write(RECORD, record)
    writes = []

    def written(_uc, _access, address, size, _value, _data):
        writes.append((address, address + size))

    for address, length in pages:
        cpu.add_hook(UC_HOOK_MEM_WRITE, written, begin=address, end=address + length - 1)
    return writes


def _stop_after(cpu, entry, stop):
    cpu.ends.add(stop)
    try:
        result = cpu.run(entry, count=150000)
        assert cpu.reg("pc") == stop
        return result
    finally:
        cpu.ends.remove(stop)


def _boot(cpu, *, heap=True):
    # Keep the native config CRC/fallback and memcpy paths. Stub only scheduling.
    cpu.stub(0x0E070AB0)
    cpu.stub(0x0E070AEC)
    if heap:
        assert cpu.run(T.MOUSE_HEAP_INIT) == 0
    result = _stop_after(cpu, S.LOAD_SITE, S.LOAD_SITE + 4)
    assert cpu.reg("sp") == cpu.layout.stack and not cpu.reg("primask") and not cpu.reg("basepri")
    assert cpu.byte(PROFILE_RAM) == (PROFILE_SIZE & 255)
    return result


def _public_state(board, fields):
    fps = board.exchange(P.GET, (0, P.FPS_CUSTOM))
    assert fps[0] == 0xA1 and fps[8] == fields.get("fps", 0)
    assert fps[11:14] == bytes(fields.get("custom", (0, 0, 0)))
    recipe = board.exchange(P.GET, (0, P.SENSOR_RECIPE))
    assert recipe[0] == 0xA1 and recipe[3] == 13
    assert recipe[9:12] == bytes((0x0F, _effect(fields), fields.get("downshift", 0)))
    assert not recipe[18]


def _choose_public(board):
    for op, values in ((P.FPS_CUSTOM, WANTED["custom"]),
                       (P.SENSOR_RECIPE, (P.SENSOR_RECIPE_VERSION, _effect(WANTED), WANTED["downshift"]))):
        assert board.exchange(P.SET, (0, op, *values))[0] == 0xA1


def _bad_records(valid):
    def field(index, value):
        raw = bytearray(valid)
        raw[index] = value
        raw[14:] = (sum(raw[:14]) + 0x5A5A).to_bytes(2, "little")
        return bytes(raw)

    return (field(0, 0), field(4, 6), field(5, 1), field(5, 5), field(5, 0x28),
            field(5, 0x80), field(6, 1), field(7, 255),
            field(8, 0), field(10, 0), field(10, 13), field(11, 4), field(11, 0x24),
            field(13, 2), field(12, 1), field(7, 1), field(7, 16), field(11, 0x21),
            valid[:-1] + b"\x00", saved_v10.encode_record(fps=1), saved_v10.encode_record(lock=1))


def _verify_transactions(candidate, original):
    empty = b"\xff" * 16
    valid = pong_saved.encode_record(**WANTED)
    changed = pong_saved.encode_record(**RESTORED)
    with Arm(candidate, layout=M.replay_layout()) as cpu:
        writes = _mram(cpu, empty)
        board = M._FeatureReplay(cpu)
        _record_reply(board, P.GET, OP, empty, valid=0)
        capabilities = P.decode_capabilities(board.exchange(P.GET, (0, P.CAPS))[6:18])
        assert capabilities["flags"] & P.F_ADV_SAVED
        assert capabilities["flags"] == P.F_DB | P.F_FPS | P.F_FPS_CUSTOM | P.F_ADV_SAVED
        # The native group-1 worker handles unclaimed selectors on PONG.
        with Arm(original, layout=M.replay_layout()) as stock:
            _mram(stock, empty)
            factory = M._FeatureReplay(stock)
            for op in (3, 4, 7, 9, 10, 11, 12, 13, 15, 16, 18, 19, 20, 22, 27, 28):
                for cmd, args in ((P.GET, (0, op)), (P.SET, (0, op, 1))):
                    assert board.exchange(cmd, args) == factory.exchange(cmd, args)
            assert not writes
        cpu.run(T.MOUSE_HEAP_INIT)
        rebuild_queues(cpu)

        _choose_public(board)
        _public_state(board, WANTED)
        _record_reply(board, P.SET, (*OP, 1), valid)
        assert bytes(cpu.uc.mem_read(RECORD, S.RECORD_SIZE)) == valid
        _record_reply(board, P.GET, OP, valid)
        assert writes and all(RECORD <= lo < hi <= RECORD_END for lo, hi in writes)

        bad_commands = [(P.GET, (1, P.SAVE_ADVANCED)), (P.GET, (*OP, 1)),
                        (P.SET, OP), (P.SET, (*OP, 0)), (P.SET, (*OP, 1, 2)),
                        (P.SET, (*OP, 2)), (P.SET, (*OP, 2, *valid, 0))]
        bad_commands += [(P.SET, (*OP, 2, *raw)) for raw in _bad_records(valid)]
        writes.clear()
        for cmd, args in bad_commands:
            _reject(board, cmd, args)
        assert not writes and bytes(cpu.uc.mem_read(RECORD, S.RECORD_SIZE)) == valid

        cpu.stub(BACKEND_WRITE, value=(-5 & 0xFFFFFFFF))
        _reject(board, P.SET, (*OP, 2, *changed))
        _record_reply(board, P.GET, OP, valid)
        assert not writes

        def tear(c):
            assert c.reg("r1") == S.STORAGE_OFFSET and c.reg("r3") == S.RECORD_SIZE
            assert not c.reg("primask") and not c.reg("basepri")
            c.uc.mem_write(RECORD, bytes(c.uc.mem_read(c.reg("r2"), 8)))

        cpu.stub(BACKEND_WRITE, effect=tear)
        _reject(board, P.SET, (*OP, 2, *changed))
        _record_reply(board, P.GET, OP, changed[:8] + valid[8:], valid=0)
        cpu.stubs.pop(BACKEND_WRITE)
        _record_reply(board, P.SET, (*OP, 2, *changed), changed)
        _public_state(board, WANTED)  # Restore publishes only after cold startup.

        def read_error(c):
            assert c.reg("r1") == S.STORAGE_OFFSET and not c.reg("primask")
            return -5 & 0xFFFFFFFF

        cpu.stub(BACKEND_READ, effect=read_error)
        _reject(board, P.GET, OP)
        _reject(board, P.SET, (*OP, 2, *valid))
        cpu.stubs.pop(BACKEND_READ)
        _record_reply(board, P.GET, OP, valid)  # API write completed before readback failed.
        assert all(RECORD <= lo < hi <= RECORD_END for lo, hi in writes)
        assert not board.notified and not cpu.reg("primask") and not cpu.reg("basepri")
    return len(bad_commands)


def _verify_cold(candidate, original):
    empty = b"\xff" * 16
    valid = pong_saved.encode_record(**WANTED)
    legacy = saved_v10.encode_record(fps=255, custom=WANTED["custom"], sync=True, motion_path=1, live_delta=1)
    with Arm(original, layout=M.replay_layout()) as cpu:
        _mram(cpu, valid)
        stock_result = _boot(cpu)
        stock_profile = bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE))

    cases = ((valid, WANTED, True, True, (0x90, 0x90, 1, 0x9C, 0x81, 0)),
             (pong_saved.encode_record(**RESTORED), RESTORED, True, True, (2, 2, 10, 16, 0x82, 0x3F)),
             (pong_saved.encode_record(**LANDING_ONLY), LANDING_ONLY, True, True, (4, 4, 1, 0x9C, None, None)),
             (pong_saved.encode_record(**DOWNSHIFT_ONLY), DOWNSHIFT_ONLY, True, True, None),
             (legacy, dict(fps=255, custom=WANTED["custom"]), True, True, None),
             (saved_v10.encode_record(sync=False, downshift=1, ce_lite=False), {}, True, True, None),
             (saved_v10.encode_record(version=4, lock=1), {}, True, False, None),
             (valid[:8] + empty[8:], {}, True, False, None), (empty, {}, True, False, None),
             (valid, {}, False, True, None))
    for raw, fields, heap, is_valid, effects in cases:
        with Arm(candidate, layout=M.replay_layout()) as cpu:
            writes = _mram(cpu, raw)
            assert _boot(cpu, heap=heap) == stock_result
            assert bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE)) == stock_profile
            assert all(hi <= RECORD or lo >= RECORD_END for lo, hi in writes)
            board = M._PolicyReplay(cpu)
            _public_state(board, fields)
            _record_reply(board, P.GET, OP, raw, valid=int(is_valid))
            if not heap:
                _reject(board, P.SET, (*OP, 1))
                _record_reply(board, P.GET, OP, raw)
                assert all(hi <= RECORD or lo >= RECORD_END for lo, hi in writes)
            rebuild_queues(cpu)
            _public_state(board, fields)
            if fields:
                board.post_native_mode(4)
                board.consume_sensor()
                timing = fields.get("custom", dict(pong_fps.STOCK_TIMING)[0x41])
                assert tuple(board.sensor.registers[key] for key in pong_fps.TIMING_REGISTERS) == timing
                assert board.sensor.page == 0
                expected = (0x45, 0x57, 2, 0x57, 2) if fields.get("downshift") else (5, 0x4F, 0, 0x4F, 0)
                assert board.sensor.fields() == expected
                if effects is not None:
                    for key, value in zip(RECIPE_REGS, effects, strict=True):
                        if value is not None:
                            assert board.sensor.registers[key] == value, (key, board.sensor.registers[key], value)
            if raw == legacy:
                _record_reply(board, P.SET, (*OP, 1), pong_saved.encode_record(**fields))
            if raw == valid and heap:
                writes.clear()
                _stop_after(cpu, NATIVE_RESET, RESET_CALL)
                assert writes and all(PROFILE_FLASH <= lo < hi <= RECORD for lo, hi in writes)
                _record_reply(board, P.GET, OP, valid)
    return len(cases)


def _verify_interleave(candidate, meta):
    saved = meta["saved_settings"]
    valid = pong_saved.encode_record(**WANTED)
    with Arm(candidate, layout=M.replay_layout()) as cpu:
        writes = _mram(cpu, valid)
        assert cpu.run(T.MOUSE_HEAP_INIT) == 0
        board = M._FeatureReplay(cpu)
        rebuild_queues(cpu)
        _choose_public(board)
        native = cpu.image.get(saved["command"], saved["cold"] - saved["command"])
        emit_commit = assemble(call(saved["commit"], target=T.MOUSE), saved["command"])
        # The appended caller uses BLX. Stop before it, after the snapshot mask.
        at = saved["command"] + native.index(emit_commit)
        cpu.uc.mem_write(SCRATCH, M._packet(P.SET, (*OP, 1)))
        assert cpu.preempt((saved["command"], (SCRATCH,)), (NATIVE_SAVE, ()), at)
        assert cpu.reg("r0") == 19 and not cpu.reg("primask") and not cpu.reg("basepri")
        assert writes and {end <= RECORD for _, end in writes} == {False, True}
        assert all(PROFILE_FLASH <= lo < hi <= RECORD_END and not lo < RECORD < hi for lo, hi in writes)
        assert bytes(cpu.uc.mem_read(SCRATCH + 9, S.RECORD_SIZE)) == valid
        _record_reply(board, P.GET, OP, valid)

        # USB can read a pending receipt while the native config worker owns
        # the mailbox. It sees one complete new record only after publication.
        restored = pong_saved.encode_record(**RESTORED)
        request = M._packet(P.SET, (*OP, 2, *restored))
        assert board.receive(request) == 0
        board.consume_report(stop=meta["command"])
        context = cpu.uc.context_save()
        assert board.usb_reply(second_stack=True)[0] == 0xA0
        assert board.receive(M._packet(P.GET, OP), second_stack=True) == 0
        assert not board.notified
        cpu.uc.context_restore(context)
        cpu.ends.add(M.CONFIG_RELEASED)
        try:
            cpu.uc.emu_start(meta["command"] | 1, cpu.stop, count=100000)
            assert cpu.reg("pc") == M.CONFIG_RELEASED and not board.locked
        finally:
            cpu.ends.remove(M.CONFIG_RELEASED)
        assert board.usb_reply()[9:25] == restored
    return 2


def _verify_record_effects(candidate, saved):
    raw = bytearray(pong_saved.encode_record(**DOWNSHIFT_ONLY))
    counts = []
    with Arm(candidate, layout=M.replay_layout()) as cpu:
        for marker in (pong_saved.MARKER, pong_saved.LEGACY_FLAGS):
            raw[11] = marker
            accepted = 0
            for effect in range(256):
                raw[5] = effect
                raw[14:] = (sum(raw[:14]) + 0x5A5A).to_bytes(2, "little")
                try:
                    pong_saved.decode_record(raw)
                except ValueError:
                    valid = False
                else:
                    valid = True
                cpu.uc.mem_write(SCRATCH, bytes(raw))
                assert cpu.run(saved["validate"], SCRATCH) == valid, (marker, effect)
                accepted += valid
            counts.append(accepted)
    assert counts == [60, 1]
    return 512


def verify(candidate, original, *, metadata):
    """Check native commands against the shared codec and the actual exported hooks."""
    if not __debug__:
        raise RuntimeError("PONG Mouse SLZ2 verification requires Python without -O")
    saved = metadata["saved_settings"]
    M._verify_hooks(candidate, original, M._slz1_hooks(metadata))
    assert saved["storage_offset"] == S.STORAGE_OFFSET and saved["storage_bytes"] == 16
    assert original.get(S.LOAD_SITE, 4) == T.MOUSE_SAVED_SITES[S.LOAD_SITE]
    assert candidate.get(S.LOAD_SITE, 4) == assemble(f"bl #{saved['cold']:#x}", S.LOAD_SITE)
    assert all(original.end <= saved[key] < candidate.end and saved[key] in candidate.mem
               for key in ("read", "commit", "snapshot", "validate", "command", "cold"))
    return dict(result="PASS", rejected=_verify_transactions(candidate, original),
                cold_cases=_verify_cold(candidate, original),
                interleaves=_verify_interleave(candidate, metadata), storage_bytes=16,
                effect_cases=_verify_record_effects(candidate, saved),
                boundary="native Feature/config worker, MRAM read/write and cold profile load")
