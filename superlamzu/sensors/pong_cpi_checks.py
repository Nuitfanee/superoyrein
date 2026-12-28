"""Run PONG's native profile, queue, worker and SPI wrappers with wire replay."""
from struct import pack

from superlamzu.platforms.emulation import Arm
from superlamzu.targets.pong_zero import MOUSE_HEAP_INIT, MOUSE_POLICY_STATE

from . import pong_cpi as cpi
from .paw3950 import CPI_REGISTERS, encode_xy
from .pong_policy import (
    FIRST_ORIGIN, READY, SENSOR_OWNED, SENSOR_RELEASED, SENSOR_WORKER, _PolicyReplay, _verify_hooks, replay_layout,
)
from .pong_policy_checks import rebuild_queues


PROFILE = 0x230080C0
FACTORY_PROFILES = 0x0E085810
DRIVER_ID, DRIVER_POINTER, PAW3950_DRIVER = 0x2300A964, 0x2300A968, 0x0E086354
NATIVE_PROFILE, CPI_QUEUED = 0x0E070290, 0x0E0702FA


def _boot(cpu, metadata):
    board = _PolicyReplay(cpu)
    assert cpu.run(MOUSE_HEAP_INIT) == 0
    state = cpu.run(metadata["cpi"]["ensure"])
    assert state and cpu.byte(state + cpi.STATUS) == cpi.UNVERIFIED
    cpu.uc.mem_write(READY, b"\1")
    return board, state


def _post(cpu, x, y):
    cpu.run(cpi.NATIVE_REQUEST, x, y)
    expected_x, expected_y = (max(50, min(30000, axis)) for axis in (x, y))
    assert cpu.u32(cpi.REQUEST_Y) == expected_x << 16 | expected_y


def _profile(cpu, stage, primary, alternate, use_alt):
    cpu.stub(0x0E07CA1C, 1)  # Sensor initialization is not part of profile selection.
    cpu.uc.mem_write(PROFILE + 4, bytes((stage,)))
    profile = PROFILE + 224 * stage
    cpu.uc.mem_write(profile + 0x36, pack("<4H", *primary, *alternate))
    cpu.uc.mem_write(profile + 0x61, bytes((use_alt,)))
    cpu.ends.add(CPI_QUEUED)
    try:
        cpu.run(NATIVE_PROFILE, 3, 0, 0, 0)
    finally:
        cpu.ends.remove(CPI_QUEUED)
    assert cpu.reg("pc") == CPI_QUEUED


def _seen(board, xy):
    writes = [event[2:4] for event in board.sensor.events if event[:2] == ("w", 0)]
    expected = list(zip(CPI_REGISTERS, encode_xy(*xy))) + [(0x47, 1)]
    assert any(writes[i:i + len(expected)] == expected for i in range(len(writes))), writes[-12:]
    reads = [event[2:4] for event in board.sensor.events
             if event[:2] == ("r", 0) and event[2] in CPI_REGISTERS]
    assert reads[-4:] == expected[:-1], reads
    assert board.sensor.committed_resolution == encode_xy(*xy)
    assert board.sensor.page == 0


def _applied(cpu, state, xy):
    assert cpu.u32(state + cpi.APPLIED_XY) == xy[0] | (xy[1] << 16)
    assert cpu.byte(state + cpi.STATUS) == cpi.VERIFIED
    assert not cpu.u32(SENSOR_OWNED)


def _commit_boundary(worker):
    if "precommit" in worker:
        return worker["precommit"], 1
    return worker["publish"], 2  # The first publication announces APPLYING.


def _verify_m4_transitions(candidate, original, metadata):
    """Compare both axes at the PONG variant threshold and each byte carry."""
    cases = (
        ((6999, 6950), (6950, 6950), 1),
        ((7000, 50), (7000, 50), 2),
        ((6950, 6999), (6950, 6950), 1),
        ((50, 7000), (50, 7000), 2),
        ((6999, 6999), (6950, 6950), 1),
        ((12800, 12850), (12800, 12850), 2),
        ((25600, 25650), (25600, 25650), 2),
        ((12849, 25649), (12800, 25600), 2),
    )
    layout = replay_layout()
    with Arm(original, layout=layout) as factory, Arm(candidate, layout=layout) as cpu:
        stock = _PolicyReplay(factory)
        board, state = _boot(cpu, metadata)
        for replay in (stock, board):
            replay.post_native_mode(4)
            replay.consume_sensor()
            # Native RF bring-up rebuilds all queues while the PAW remains
            # in m4v1. The next CPI crossing still owns its m4 transition.
            rebuild_queues(replay.cpu)
            assert replay.cpu.byte(cpi.MODE) == 4 and replay.cpu.byte(cpi.VARIANT) == 1
        for requested, applied, variant in cases:
            for replay in (stock, board):
                replay.sensor.events.clear()
                _post(replay.cpu, *requested)
                replay.consume_sensor()
                # Both variants complete within a single native dequeue.
                assert not replay.pending_sensor()
                assert replay.cpu.byte(cpi.MODE) == 4 and replay.cpu.byte(cpi.VARIANT) == variant
                assert replay.sensor.committed_resolution == encode_xy(*applied)
            _seen(board, applied)
            _applied(cpu, state, applied)
    return len(cases)


def _verify_profile_commands(candidate, original, metadata):
    cases = (
        ((50, 30000), (50, 30000), (50, 30000)),
        ((30001, 99), (30000, 99), (30000, 50)),
        ((29999, 65535), (29999, 30000), (29950, 30000)),
        ((49, 800), (50, 800), (50, 800)),
    )
    layout = replay_layout()
    with Arm(original, layout=layout) as factory, Arm(candidate, layout=layout) as cpu:
        stock = _PolicyReplay(factory)
        board, state = _boot(cpu, metadata)
        profiles = original.get(FACTORY_PROFILES, 688)
        for arm in (factory, cpu):
            arm.uc.mem_write(READY, b"\1")
            arm.uc.mem_write(FIRST_ORIGIN, b"\1")
            arm.uc.mem_write(PROFILE, profiles)
            arm.uc.mem_write(PROFILE + 4, b"\0")
            arm.uc.mem_write(DRIVER_ID, b"\3")
            arm.put32(DRIVER_POINTER, PAW3950_DRIVER)
            for service in (0x0E07B4AC, 0x0E06DF54):
                arm.stub(service)

        for requested, readback, applied in cases:
            payload = b"\1" + pack(">HH", *requested)
            header = bytes((0xA1, 0, 0, 5, 1))
            reply = header + b"\x83\1" + pack(">HH", *readback)
            for replay in (stock, board):
                replay.sensor.events.clear()
                assert replay.exchange(3, payload, group=1)[:11] == header + b"\x03" + payload
                assert replay.exchange(0x83, (1,), group=1)[:11] == reply
                assert replay.pending_sensor() == 1 and not replay.sensor.events
            for replay in (stock, board):
                replay.consume_sensor()
                assert replay.sensor.committed_resolution == encode_xy(*applied)
            _seen(board, applied)
            _applied(cpu, state, applied)
    return len(cases)


def verify(candidate, original, *, metadata):
    """Verify CPI inside the exact Builder-exported sample ownership path."""
    from unicorn import UC_HOOK_CODE

    if not __debug__:
        raise RuntimeError("PONG CPI verification requires Python without -O")
    cpi.native_guards(original)
    worker = metadata["cpi"]
    _verify_hooks(candidate, original, (
        (cpi.REQUEST_PAIR, worker["request"], (f"b.w #{worker['request']:#x}", *(("nop",) * 4)), cpi.REQUEST_PAIR),
        (cpi.MODE5_RESTORE, metadata["policy"]["commit5"],
         f"b.w #{metadata['policy']['commit5']:#x}", cpi.MODE5_RESTORE),
    ))
    entries = ("apply", "event", "invalidate", "publish", "variant")
    for key in entries + (("precommit",) if "precommit" in worker else ()):
        entry = worker[key]
        if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
            raise ValueError(f"PONG CPI entry is outside the APP tail: {key}")

    layout = replay_layout()
    profile_cases = ((0, False, (50, 30000)), (1, True, (12850, 12800)), (2, False, (800, 6950)))
    for stage, alternate, selected in profile_cases:
        with Arm(original, layout=layout) as factory, Arm(candidate, layout=layout) as cpu:
            stock = _PolicyReplay(factory)
            factory.uc.mem_write(READY, b"\1")
            board, state = _boot(cpu, metadata)
            for arm in (factory, cpu):
                pairs = ((100, 150), selected) if alternate else (selected, (100, 150))
                _profile(arm, stage, *pairs, alternate)
            for replay in (stock, board):
                assert replay.pending_sensor() == 1 and not replay.sensor.events
                replay.consume_sensor()
                assert not replay.pending_sensor()
                assert replay.sensor.committed_resolution == encode_xy(*selected)
            _seen(board, selected)
            _applied(cpu, state, selected)
            assert not any(e[0] == "r" and e[2] in CPI_REGISTERS for e in stock.sensor.events)

    boundary_cases = (
        ((50, 30000), (50, 30000)),
        ((30000, 50), (30000, 50)),
        ((99, 29999), (50, 29950)),
        ((29999, 6999), (29950, 6950)),
    )
    with Arm(original, layout=layout) as factory, Arm(candidate, layout=layout) as cpu:
        stock = _PolicyReplay(factory)
        factory.uc.mem_write(READY, b"\1")
        board, state = _boot(cpu, metadata)
        for requested, applied in boundary_cases:
            for replay in (stock, board):
                replay.sensor.events.clear()
                _post(replay.cpu, *requested)
                replay.consume_sensor()
                assert replay.sensor.committed_resolution == encode_xy(*applied)
            _seen(board, applied)
            _applied(cpu, state, applied)

    with Arm(candidate, layout=layout) as cpu:
        board, state = _boot(cpu, metadata)
        first, second = (6950, 7000), (6950, 6950)
        board.post_native_mode(4, x=first[0], y=second[1])
        board.consume_sensor()
        assert cpu.byte(cpi.VARIANT) == 1
        _post(cpu, *first)
        cpu.add_hook(UC_HOOK_CODE, lambda *_: cpu.setreg("pc", cpu.stop),
                     begin=SENSOR_RELEASED, end=SENSOR_RELEASED)
        boundary, nth = _commit_boundary(worker)
        assert cpu.preempt((SENSOR_WORKER, ()), (cpi.NATIVE_REQUEST, second), boundary, nth=nth)
        _applied(cpu, state, first)
        assert cpu.byte(cpi.VARIANT) == 2 and board.pending_sensor() == 1
        assert cpu.u32(cpi.REQUEST_Y) == second[0] << 16 | second[1]
        cpu.run(SENSOR_WORKER, count=150000)
        assert not board.pending_sensor() and cpu.byte(cpi.VARIANT) == 1
        _applied(cpu, state, second)
        assert not cpu.reg("primask") and not cpu.reg("basepri")

    invalid_requests = ((49, 800), (800, 49), (30001, 800), (350, 30001), (65586, 50))
    with Arm(candidate, layout=layout) as cpu:
        board, state = _boot(cpu, metadata)
        before, final = (1200, 2000), (12900, 30000)
        _post(cpu, *before)
        board.consume_sensor()
        for attempted in invalid_requests:
            board.sensor.events.clear()
            board.post_sensor_event(cpi.EVENT, *attempted)
            board.consume_sensor()
            assert not board.sensor.events and cpu.byte(state + cpi.STATUS) == cpi.INVALID
            assert cpu.u32(state + cpi.APPLIED_XY) == before[0] | before[1] << 16
            assert board.sensor.committed_resolution == encode_xy(*before)
            assert not cpu.u32(SENSOR_OWNED)
        _post(cpu, 6999, 750)
        board.consume_sensor()
        _applied(cpu, state, (6950, 750))
        board.sensor.events.clear()
        board.post_native_mode(5, x=final[0], y=final[1])
        board.consume_sensor()
        _seen(board, final)
        _applied(cpu, state, final)

    faults = (("w", 0x48), ("w", 0x49), ("w", 0x4A), ("w", 0x4B), ("w", 0x47), ("r", 0x4B))
    for kind, register in faults:
        with Arm(candidate, layout=layout) as cpu:
            board, state = _boot(cpu, metadata)
            first, second = (800, 1150), (1250, 12900)
            _post(cpu, *first)
            board.consume_sensor()
            board.sensor.events.clear()
            board.sensor.fault = lambda e: e[:3] == (kind, 0, register)
            _post(cpu, *second)
            board.consume_sensor()
            assert cpu.byte(state + cpi.STATUS) == cpi.UNVERIFIED
            assert cpu.u32(state + cpi.APPLIED_XY) == first[0] | first[1] << 16
            assert cpu.byte(MOUSE_POLICY_STATE + 6) == cpi.CPI_BLOCKED and cpu.u32(SENSOR_OWNED)
            assert board.sensor.page == 0
            if kind == "w" and register != 0x47:
                assert board.sensor.committed_resolution == encode_xy(*first)
                assert not any(e[:3] == ("w", 0, 0x47) for e in board.sensor.events)
            board.sensor.fault = None
            board.sensor.events.clear()
            board.post_sensor_event(7, 1)
            board.consume_sensor()
            _applied(cpu, state, second)
            assert board.sensor.committed_resolution == encode_xy(*second)

    with Arm(candidate, layout=layout) as cpu:
        board, state = _boot(cpu, metadata)
        board.sensor.page = 5
        board.sensor.fault = lambda e: e == ("w", 5, 0x7F, 0)
        _post(cpu, 800, 900)
        board.consume_sensor()
        assert board.sensor.page == 5 and cpu.byte(state + cpi.STATUS) == cpi.PAGE_FAULT
        assert cpu.byte(MOUSE_POLICY_STATE + 6) == cpi.CPI_BLOCKED | cpi.PAGE_UNKNOWN
        assert cpu.u32(SENSOR_OWNED)
        board.sensor.fault = None
        _post(cpu, 1000, 1250)
        board.consume_sensor()
        _applied(cpu, state, (1000, 1250))
        assert board.sensor.page == 0

    with Arm(candidate, layout=layout) as cpu:
        board, state = _boot(cpu, metadata)
        before, final = (1100, 1350), (12900, 30000)
        _post(cpu, *before)
        board.consume_sensor()
        board.sensor.fault = lambda e: e == ("w", 0, 0x4B, encode_xy(*final)[-1])
        board.post_native_mode(5, x=final[0], y=final[1])
        board.consume_sensor()
        assert board.sensor.committed_resolution == encode_xy(3200, 3200)
        assert cpu.byte(state + cpi.STATUS) == cpi.UNVERIFIED
        assert cpu.u32(state + cpi.APPLIED_XY) == before[0] | before[1] << 16
        assert cpu.byte(MOUSE_POLICY_STATE + 6) == cpi.CPI_BLOCKED and cpu.u32(SENSOR_OWNED)
        board.sensor.fault = None
        board.post_native_mode(5, x=final[0], y=final[1])
        board.consume_sensor()
        _applied(cpu, state, final)
        assert board.sensor.committed_resolution == encode_xy(*final)

    return dict(result="PASS", profiles=len(profile_cases),
                profile_commands=_verify_profile_commands(candidate, original, metadata),
                m4_transitions=_verify_m4_transitions(candidate, original, metadata),
                boundary_requests=len(boundary_cases),
                invalid_requests=len(invalid_requests), spi_faults=len(faults) + 2, interleaves=1,
                native_mode5_restore=True, protection="burst gate until verified CPI and Bank 0")
