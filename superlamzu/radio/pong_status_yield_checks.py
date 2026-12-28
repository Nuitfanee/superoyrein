"""Replay native PONG input and long-fragment scheduling on the exported HEX."""

from struct import pack

from . import pong_status_yield as turn
from .pong_live_delta import COPY, _QueueReplay
from .pong_mouse_rf_checks import PICKER, RADIO, RX_IRQ, TX_PID, receive
from superlamzu.delivery.pong_motion_queue import READ, WRITE
from superlamzu.targets.pong_zero import MOUSE_QUEUE_REBUILD

QUEUE5 = turn.QUEUE_BASE + 5 * turn.QUEUE_STRIDE
FRAGMENTS = (b"\x15abcde", b"\x2dfg")


def empty(cpu):
    return cpu.byte(QUEUE5 + READ) == cpu.byte(QUEUE5 + WRITE)


def next_frame(cpu):
    """Run the native picker and encoder with a retired transmit owner."""
    cpu.uc.mem_write(turn.ACTIVE, b"\0")
    cpu.run(PICKER)
    output = _QueueReplay.OUTPUT
    cpu.uc.mem_write(output, b"\0" * 8)
    if not cpu.run(_QueueReplay.FRAME, output):
        return None
    return bytes(cpu.uc.mem_read(output + 2, cpu.byte(output) - 1))


def _motion(x, y):
    return pack("<BBhh", 2, 0, x, y)


def framed_reply(cpu, raw):
    """Use actual configuration Q5 records with one real motion packet per fragment."""
    fragments, inputs = [], []
    for index, _ in enumerate(range(0, len(raw), 5), start=1):
        cpu.uc.mem_write(_QueueReplay.PACKET, bytes(4) + pack("<hh", index, -index))
        assert cpu.run(_QueueReplay.SENDER, 9, _QueueReplay.PACKET) == 1
        frame = next_frame(cpu)
        assert frame == _motion(index, -index) and cpu.byte(turn.PENDING) == 5
        inputs.append(frame)
        fragment = next_frame(cpu)
        assert fragment and cpu.byte(turn.ACTIVE) == 5 and not cpu.byte(turn.PENDING)
        fragments.append(fragment)
    assert empty(cpu) and next_frame(cpu) is None
    assert b"".join(fragment[1:] for fragment in fragments) == raw
    return fragments, len(inputs)


def verify(candidate, original, *, metadata, session):
    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_policy import replay_layout
    from superlamzu.targets.pong_zero import MOUSE_HEAP_INIT

    if not __debug__:
        raise RuntimeError("PONG fragment rotation verification requires Python without -O")
    turn.verify_hooks(candidate, original, metadata)
    if metadata["state_offset"] != turn.OFFSET or metadata["state_bytes"] != turn.SIZE:
        raise ValueError("PONG fragment rotation state does not match its session layout")

    def start(cpu, allocate):
        replay = _QueueReplay(cpu)
        pointer = 0
        if allocate:
            assert cpu.run(MOUSE_HEAP_INIT) == 0
            pointer = cpu.run(session["ensure"])
            assert pointer and not cpu.byte(pointer + turn.OFFSET)
        return replay, pointer + turn.OFFSET if pointer else 0

    def enqueue(replay):
        call, args = replay.packet(5, b"\x07\0abcdefg")
        assert replay.cpu.run(call, *args) == 1

    def play(image, case, allocate):
        with Arm(image, layout=replay_layout()) as cpu:
            replay, state = start(cpu, allocate)
            enqueue(replay)
            depth = 8 if case == "full" else 2
            if case in ("button", "drag"):
                assert replay.input(7, 1) == 1
            if case in ("wheel", "scroll"):
                assert replay.input(8, 1) == 1
            if case == "latch":
                replay.fast(1)
            if case not in ("idle", "button", "wheel"):
                for index in range(depth):
                    assert replay.send(index + 1, 2) == 1
            if case == "full":
                assert replay.header() == (0, 8, 9, 12)
            if case == "handshake":
                cpu.uc.mem_write(turn.HANDSHAKE, b"\1")
            frames = []
            for _ in range(depth + 2):
                frame = next_frame(cpu)
                if frame is None:
                    break
                frames.append(frame)
                if cpu.byte(turn.ACTIVE) == 5:
                    assert not cpu.byte(turn.PENDING) and (not state or not cpu.byte(state))
                elif state:
                    assert bool(cpu.byte(state)) == bool(cpu.byte(turn.PENDING))
            assert empty(cpu)
            assert not cpu.reg("primask") and not cpu.reg("basepri")
            return tuple(frames)

    x, y = _motion(1, 2), _motion(2, 2)
    first, last = FRAGMENTS
    baseline = (*FRAGMENTS, x, y)
    assert play(original, "motion", False) == play(candidate, "motion", False) == baseline
    assert play(candidate, "handshake", True) == baseline
    assert play(candidate, "motion", True) == (x, first, y, last)
    assert play(candidate, "full", True) == (x, first, y, last, *(_motion(i, 2) for i in range(3, 9)))
    assert play(candidate, "idle", True) == FRAGMENTS
    for case in ("button", "wheel", "drag", "scroll", "latch"):
        native = play(original, case, False)
        assert native[:2] == FRAGMENTS and play(candidate, case, True) == native, case
    with Arm(candidate, layout=replay_layout()) as cpu:
        replay, state = start(cpu, True)
        enqueue(replay)
        assert replay.send(7, -7) == 1
        cpu.run(PICKER)
        sent = replay.wire(8)
        assert sent[2:] == _motion(7, -7) and cpu.byte(state) == 1
        before = bytes(cpu.uc.mem_read(QUEUE5, 10))
        for original_state in (4, 6):
            assert replay.wire(original_state) == sent
            assert cpu.byte(turn.PENDING) == 5 and cpu.byte(state) == 1
            assert bytes(cpu.uc.mem_read(QUEUE5, 10)) == before
        cpu.run(MOUSE_QUEUE_REBUILD)
        assert empty(cpu) and not cpu.byte(state)
        enqueue(replay)
        assert replay.send(8, -8) == 1
        assert next_frame(cpu) == _motion(8, -8) and next_frame(cpu) == first
    with Arm(candidate, layout=replay_layout()) as cpu:
        replay, state = start(cpu, True)
        enqueue(replay)
        cpu.run(PICKER)
        # Radio may interrupt the lower-priority copy before Q2 publishes.
        output = replay.OUTPUT
        assert cpu.preempt(replay.motion(9, -9), (replay.FRAME, (output,)), COPY)
        assert bytes(cpu.uc.mem_read(output + 2, 6)) == first and not cpu.byte(state)
        assert next_frame(cpu) == _motion(9, -9) and cpu.byte(state) == 1
        assert next_frame(cpu) == last and not cpu.byte(state)
    for mode in (1, 2):
        with Arm(candidate, layout=replay_layout()) as cpu:
            replay, _ = start(cpu, True)
            enqueue(replay)
            cpu.run(PICKER)
            first_q5 = replay.wire(8)
            pid = cpu.byte(TX_PID)
            assert first_q5[2:] == first and cpu.byte(turn.OUTSTANDING) == 5
            dma_before = bytes(cpu.uc.mem_read(replay.DMA, len(first_q5)))
            # A deliberately preempted native TX compares both the still-frozen
            # reply and the pending input latch. A fast edge may not write DMA.
            replay.fast(4, immediate=True, mode=mode)
            assert bytes(cpu.uc.mem_read(replay.DMA, len(first_q5))) == dma_before
            cpu.put32(RADIO + 0x21c, 1)
            cpu.run(RX_IRQ)
            assert cpu.byte(replay.RF_STATE) == 6 and cpu.byte(turn.OUTSTANDING) == 5
            assert cpu.uc.mem_read(replay.FROZEN, len(first_q5)) == first_q5
            receive(cpu, (2, pid, 0xa8))
            assert cpu.byte(replay.RF_STATE) == 6 and cpu.byte(turn.OUTSTANDING) == 5
            retry = replay.wire(6)
            assert retry[2:] == first and retry[1] & 1 == pid
            receive(cpu, (2, pid ^ 1, 0xa8))
            assert cpu.byte(replay.RF_STATE) == 8 and cpu.byte(turn.OUTSTANDING) == 0
            cpu.run(PICKER)
            assert replay.wire(8)[2:] == last and empty(cpu)
    return dict(result="PASS", max_wait=1, first_input_slot=[2, 0], last_fragment_slot=[1, 3],
                frozen_retries=[4, 6], warm_rebuild=True, fallback_without_session=True,
                queue_publish_interleave=True, native_input_orders=5,
                short_tx_retirement=True, short_defers_for_reliable=True,
                boundary="native queue, picker, frame, TIMER and RADIO IRQ")
