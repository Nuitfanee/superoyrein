"""Replay `.04.00` receiver Feature requests through both native RF consumers."""

from unicorn import UC_HOOK_CODE

from superlamzu.config import pong_saved, protocol as p
from superlamzu.config.product_version import version_bytes
from superlamzu.platforms.emulation import Arm
from superlamzu.sensors import pong_recipe

from . import mouse_native as m
from .mouse_checks import FACTORY_PROFILES, PROFILE_BYTES, SAVE_DELAY, receive_rf, replay_layout
from .mouse_sensor_checks import LOD_CHOICE, SAVE_RECORD, SensorReplay, _lod_wire, _mram
from .receiver_checks import _interleaved_feature, _uplink, downlink_fragments, n, packet


def _blocking_receive(cpu, parts):
    """Let the old blocking RF worker dequeue each real queue record."""
    loop, scratch = m.runtime(0x0E087A34), 0x23020000
    for index, part in enumerate(parts):
        cpu.uc.mem_write(scratch, part)
        assert cpu.run(m.RELAY_ENQUEUE, 0, scratch, len(part)) == 1
        visits = 0

        def stop(uc, *_):
            nonlocal visits
            visits += 1
            if visits == 2:
                cpu.ends.add(loop)
                uc.emu_stop()

        hook = cpu.uc.hook_add(UC_HOOK_CODE, stop, begin=loop, end=loop)
        try:
            cpu.run(m.RELAY_CONSUMERS[0])
            assert cpu.reg("pc") == loop and visits == 2
        finally:
            cpu.uc.hook_del(hook)
            cpu.ends.discard(loop)
        assert bool(cpu.byte(m.MAILBOX_BUSY)) == (index + 1 == len(parts))


def _mouse_cases(board, roundtrip):
    cpu = board.cpu
    for blocking in (False, True):
        assert p.decode_capabilities(roundtrip(p.GET, p.CAPS, blocking=blocking))
        assert roundtrip(p.GET, p.PRODUCT_VERSION, blocking=blocking) == bytes((0, p.PRODUCT_VERSION)) + version_bytes('PONG_ZERO')

    cpu.stub(SAVE_DELAY, value=1)
    key, fields = p.DEBOUNCE, bytes((3, 5, 17, 19))
    cpu.run(m.RELOAD_DB)
    defaults = roundtrip(p.GET, key, profile=1)
    assert defaults == bytes((1, *p.DB_FACTORY)), defaults.hex()
    assert roundtrip(p.SET, key, fields, profile=1, blocking=True, retry=True) == b"\1" + fields
    assert roundtrip(p.GET, key, profile=1) == b"\1" + fields
    assert bytes(cpu.uc.mem_read(m.PROFILES + 7, len(fields))) == fields

    assert cpu.run(m.HEAP_INIT) == 0
    board.ready()
    board.mode(4)
    board.drain()
    stock_timing = board.sensor.timing()
    wanted, choice = (41, 7, 2), p.CUSTOM_FPS_ID
    assert roundtrip(p.SET, p.FPS_CUSTOM, wanted) == bytes((0, p.FPS_CUSTOM, choice, 0, 1, *wanted, 0, 0, 0, 0))
    assert board.pending() == 1
    board.drain()
    assert board.sensor.timing() == wanted
    assert roundtrip(p.GET, p.FPS_CUSTOM, blocking=True) == bytes((0, p.FPS_CUSTOM, choice, choice, 0,
                                                                *wanted, 0, 0, 0, 0))
    assert roundtrip(p.SET, p.FPS, (0,), blocking=True) == bytes((0, p.FPS, 0, 0, 1, 1))
    board.drain()
    assert board.sensor.timing() == stock_timing
    assert roundtrip(p.GET, p.FPS) == bytes((0, p.FPS, 0, 0, 0, 1))
    assert roundtrip(p.SET, p.FPS_CUSTOM, wanted, blocking=True) == bytes((0, p.FPS_CUSTOM, choice, 0, 1,
                                                                         *wanted, 0, 0, 0, 0))
    board.drain()
    assert board.sensor.timing() == wanted

    op, version, effect = p.SENSOR_RECIPE, p.SENSOR_RECIPE_VERSION, 0x5A
    recipe = roundtrip(p.GET, op)
    assert recipe[:9] == bytes((0, op, version, 0x0F, 0, 0, pong_recipe.STOCK, 0, 0)), recipe.hex()
    recipe = roundtrip(p.SET, op, (version, effect, 1), blocking=True)
    assert recipe[:7] == bytes((0, op, version, 0x0F, effect, 1, pong_recipe.PENDING))
    assert board.pending() == 1
    board.drain()
    recipe = roundtrip(p.GET, op)
    assert recipe[:9] == bytes((0, op, version, 0x0F, effect, 1, pong_recipe.VERIFIED, 0x41, 1)), recipe.hex()
    fields = ((12, 0x4D), (24, 0x54), (0, 0x78), (0, 0x79), (13, 0x4F), (6, 0x6B))
    assert tuple(board.sensor.registers[field] for field in fields) == (0x90, 0x90, 0x01, 0x9C, 0x81, 0x00)
    return wanted


def _verify_saved(board, roundtrip, wanted):
    op = p.SAVE_ADVANCED
    empty = b"\xff" * p.ADV_RECORD_BYTES
    native = _mram(board.cpu, empty)
    snapshot = pong_saved.encode_record(fps=p.CUSTOM_FPS_ID, custom=wanted, landing=2, high_dpi=3,
                                        deadzone=1, downshift=1)
    restored = pong_saved.encode_record(fps=p.CUSTOM_FPS_ID, custom=(29, 5, 5), landing=3, high_dpi=2, deadzone=3)
    written = [(a, a + 1) for a in range(SAVE_RECORD, SAVE_RECORD + p.ADV_RECORD_BYTES)]
    assert roundtrip(p.GET, op) == bytes((0, op, 0)) + empty and not native
    assert roundtrip(p.SET, op, (1,), retry=True) == bytes((0, op, 1)) + snapshot
    assert native == written
    assert roundtrip(p.GET, op, blocking=True, interleave=True) == bytes((0, op, 1)) + snapshot
    bogus = (2, *restored, 0)
    assert roundtrip(p.SET, op, bogus, blocking=True, status=0xA2) == bytes((0, op, *bogus))
    assert native == written
    assert roundtrip(p.SET, op, (2, *restored), blocking=True) == bytes((0, op, 1)) + restored
    assert roundtrip(p.GET, op, interleave=True) == bytes((0, op, 1)) + restored
    assert native == written * 2 and bytes(board.cpu.uc.mem_read(SAVE_RECORD, len(restored))) == restored
    return dict(reads=3, writes=2, rejected_tail_zero=True, readback_interleaves=2)


def _verify_lod(board, transfer):
    cpu = board.cpu
    cpu.uc.mem_write(m.PROFILES + 4, b"\0")
    cases = ((False, 1, 0x87, 0), (True, 1, 0x8A, 0x8A), (False, 2, 0x8A, None))
    jobs = len(board.jobs)
    for index, (blocking, profile, code, register) in enumerate(cases, 1):
        field = m.PROFILES + (profile - 1) * 224 + 0x5E
        board.sensor.events.clear()
        cached = cpu.byte(LOD_CHOICE)
        assert not board.pending()
        set_report = packet(0x08, code, target=2, profile=profile)
        get_report = packet(0x88, 0, target=2, profile=profile)
        assert transfer(set_report, blocking=blocking) == bytes((profile, code))
        assert cpu.byte(field) == code and board.jobs[jobs:] == [(8, 0)] * index
        assert transfer(get_report, blocking=not blocking) == bytes((profile, code))
        assert board.jobs[jobs:] == [(8, 0)] * index
        assert not board.sensor.events and cpu.byte(LOD_CHOICE) == cached
        assert bool(board.pending()) == (register is not None)
        if register is not None:
            board.consume()
            assert cpu.byte(LOD_CHOICE) == code
            _lod_wire(board, register)
    return dict(result="PASS", reads=len(cases), writes=len(cases), active_spi_writes=2, inactive_saved=True)


def verify_pair(receiver, factory_mouse, mouse, metadata):
    assert metadata["allow_relay"]
    reads = writes = wireless_retries = interleaves = 0
    consumers = set()
    with Arm(mouse, layout=replay_layout()) as cpu:
        board = SensorReplay(cpu)
        cpu.uc.mem_map(m.GRTC & ~0xFFF, 0x1000)
        cpu.uc.mem_write(m.PROFILES, factory_mouse.get(FACTORY_PROFILES, PROFILE_BYTES))
        cpu.run(m.QUEUE_REBUILD)
        cpu.uc.mem_write(m.RF_LINK, b"\1\1\1")
        cpu.uc.mem_write(m.TRANSPORT, b"\1\0")
        for address, own, callback in (
            (m.CONFIG_WAIT, 0x23005B54, board.wait),
            (m.CONFIG_LOCK, 0x23009C04, board.lock),
            (m.CONFIG_UNLOCK, 0x23009C04, board.unlock),
        ):
            def service(arm, own=own, callback=callback):
                if arm.reg("r0") != own:
                    return callback(arm)

            cpu.stub(address, effect=service)

        received = []
        cpu.add_hook(UC_HOOK_CODE, lambda _uc, _pc, *_: received.append((cpu.reg("lr"), cpu.reg("r1"))),
                     begin=m.NATIVE_INGRESS, end=m.NATIVE_INGRESS)
        dequeue, fragment, count = m.runtime(0x0E0896A4), 0x23020100, 0x23020200

        def transfer(report, *, blocking=False, retry=False, interleave=False, status=0xA1):
            nonlocal wireless_retries, interleaves
            if interleave:
                pending, parts = _interleaved_feature(receiver, report)
                interleaves += 1
            else:
                pending = receiver.exchange(report)
                parts = downlink_fragments(receiver.cpu)
            assert pending == report and parts
            received.clear()
            if blocking:
                _blocking_receive(cpu, parts)
            else:
                receive_rf(cpu, parts)
            lr = m.RF_LRS[0 if blocking else 1]
            assert received == [(lr, len(parts) * 4)] and board.notified == 1
            consumers.add(lr)
            end = min(6 + report[3], len(parts) * 4)
            assert bytes(cpu.uc.mem_read(m.MAILBOX, end)) == b"\xa0" + report[1:end]
            board.consume_report()
            response = bytes(cpu.uc.mem_read(m.MAILBOX, 64))
            assert response[:3] == bytes((status, 0, 2)) and response[4:6] == report[4:6], response[:16].hex()
            parts = []
            while cpu.run(dequeue, 5, fragment, count):
                size = cpu.byte(count)
                assert 2 <= size <= 6 and len(parts) < 13
                parts.append(bytes(cpu.uc.mem_read(fragment, size)))
            length = 6 + response[3]
            assert parts and b"".join(part[1:] for part in parts) == response[:length]
            for index, part in enumerate(parts):
                assert receiver.read() == pending
                pid = receiver.cpu.byte(n.RX_PID)
                ack = _uplink(receiver.cpu, part, pid=pid)
                assert ack[1] & 1 == pid ^ 1
                if retry and index == 0:
                    assert _uplink(receiver.cpu, part, pid=pid) == ack
                    wireless_retries += 1
            assert receiver.read() == response[:length] + report[length:]
            return response[6:length]

        def roundtrip(command, op, args=(), *, profile=0, status=0xA1, **options):
            nonlocal reads, writes
            report = packet(command, op, target=2, profile=profile, args=args)
            payload = transfer(report, status=status, **options)
            if op == p.CAPS:
                assert p.decode_capabilities(payload) == {key: value for key, value in metadata["capabilities"].items()
                                                         if key != "operation"}
            reads += status == 0xA1 and command == p.GET
            writes += status == 0xA1 and command == p.SET
            return payload

        timing = _mouse_cases(board, roundtrip)
        saved = _verify_saved(board, roundtrip, timing)
        lod = _verify_lod(board, transfer)
    assert consumers == set(m.RF_LRS)
    return dict(paired_reads=reads, paired_writes=writes, paired_saved=saved, paired_lod=lod,
                paired_wireless_retries=wireless_retries, paired_readback_interleaves=interleaves,
                native_mouse_consumers=len(consumers))
