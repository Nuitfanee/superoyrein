"""PONG CPURAD adapter for the SUPER target2 downlink and Q5 replies."""

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as p
from superlamzu.targets.pong_zero import MOUSE_RAM_CODE, RECEIVER_CPURAD, RECEIVER_RELAY_SITES

from . import pong_receiver_native as native_rx
from . import pong_receiver_q5

HOOK = 0x0E0B2700
HOOK_PREIMAGE = RECEIVER_RELAY_SITES[HOOK]
_COPY = 0x0E0B271C
_GUARDS = {
    **RECEIVER_RELAY_SITES,
    0x0E0B26F0: bytes.fromhex("03ffab78022b25d101f0e4fe08281bd1"),
    _COPY: bytes.fromhex("224614490df105000ff0adfe052001a98df80440"),
    native_rx.LOCAL_REPLY: bytes.fromhex("2b700be0013ce4b2e6e7a023"),
    native_rx.RADIO_ENQUEUE: bytes.fromhex("5ff800f067250023"),
    0x0E0C53F8: bytes.fromhex("2de9f043804614460f4685b000293ad0"),
    0x0E0C5F00: bytes.fromhex("2de9f0410646104631b31ab34ff42078"),
}


def install(builder):
    """Preserve exact SLZ1 lengths only after the native link check succeeds."""
    if (builder.target.model, builder.target.role) != (RECEIVER_CPURAD.model, RECEIVER_CPURAD.role):
        raise ValueError("PONG target2 relay requires the PONG CPURAD APP")
    native_rx.guard(builder.image, _GUARDS, "target2 relay")
    pong_receiver_q5.native_guards(builder.image)
    if builder.extension_range is None:
        builder.prepare()
    entry = builder.code("receiver_slz1_relay", [
        f"ldr r3,={native_rx.SHADOW:#x}", "ldrb r4,[r3,#3]",
        "ldrb r2,[r3,#4]", f"cmp r2,#{p.GROUP}", "bne original",
        "ldrb r2,[r3,#5]", f"cmp r2,#{p.GET}", "beq slz1",
        f"cmp r2,#{p.SET}", "bne original",
        "slz1:", "cmp r4,#2", "blo invalid", "cmp r4,#58", "bhi invalid",
        "adds r4,#6", f"b.w #{_COPY:#x}",
        "original:", f"b.w #{HOOK + 4:#x}",
        "invalid:", "movs r3,#0xa2", f"b.w #{native_rx.LOCAL_REPLY:#x}", ".ltorg",
    ])
    builder.patch(HOOK, HOOK_PREIMAGE, assemble(f"b.w #{entry:#x}", HOOK), "preserve exact PONG SLZ1 lengths")
    return dict(entry=entry, target=2, max_payload=58, fragment_bytes=4, q5=pong_receiver_q5.install(builder))


def _mouse_runtime(address):
    flash, ram, _ = MOUSE_RAM_CODE
    return address - flash + ram


def _mouse_receive(cpu, parts, *, batched=False):
    from superlamzu.sensors.pong_sensor_state import MAILBOX_BUSY

    from . import pong_mouse_rf_checks as rf

    if batched:
        # Delay the native reassembly worker while successive IRQs admit
        # fragments to the new 32-record radio ring.
        for part in parts:
            write = cpu.byte(rf.RX_RING)
            header = (cpu.byte(rf.REVERSE_PID) << 1) | (cpu.byte(rf.TX_PID) ^ 1)
            rf.receive(cpu, bytes((6, header)) + part)
            assert cpu.byte(rf.RX_RING) == (write + 1) & 255
            assert not cpu.byte(MAILBOX_BUSY)
    for index, part in enumerate(parts):
        if batched:
            assert cpu.run(rf.RX_CONSUME) == 1
        else:
            rf.consume(cpu, part)
        assert bool(cpu.byte(MAILBOX_BUSY)) == (index + 1 == len(parts))
    assert cpu.byte(rf.RX_RING) == cpu.byte(rf.RX_RING + 1)


def _verify_mouse_reassembly(factory, receive, cases):
    from unicorn import UC_HOOK_CODE

    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_policy_checks import _FeatureReplay, replay_layout
    from superlamzu.sensors.pong_sensor_state import MAILBOX, MAILBOX_BUSY, NATIVE_INGRESS

    from . import pong_mouse_rf_checks as rf

    with Arm(factory, layout=replay_layout()) as cpu:
        board = _FeatureReplay(cpu)
        rf.prepare(cpu)
        received = []
        cpu.add_hook(UC_HOOK_CODE, lambda _uc, _address, *_: received.append(cpu.reg("r1")),
                     begin=NATIVE_INGRESS, end=NATIVE_INGRESS)
        for report in cases:
            cpu.uc.mem_write(MAILBOX_BUSY, b"\0")
            board.notified = 0
            received.clear()
            _, parts = receive(report)
            assert parts
            _mouse_receive(cpu, parts)
            payload_end = 6 + report[3]
            assert received == [len(parts) * 4]
            expected = (b"\xa0" + report[1:payload_end]).ljust(64, b"\0")
            assert bytes(cpu.uc.mem_read(MAILBOX, 64)) == expected
            assert board.notified == 1
            assert not cpu.reg("primask") and not cpu.reg("basepri")


def _verify_lod_pair(board, factory_mouse, make_packet, transfer):
    from superlamzu.inputs import pong_debounce as db
    from superlamzu.sensors.pong_cpi_checks import DRIVER_ID, DRIVER_POINTER, PAW3950_DRIVER
    from superlamzu.sensors.pong_sensor_state import LOD_CHOICE, READY

    cpu = board.cpu
    cpu.uc.mem_write(db.PROFILES, factory_mouse.get(db._FACTORY_PROFILES, db._PROFILE_BYTES))
    cpu.uc.mem_write(db.ACTIVE_PROFILE, b"\0")
    cpu.uc.mem_write(DRIVER_ID, b"\3")
    cpu.put32(DRIVER_POINTER, PAW3950_DRIVER)
    cpu.uc.mem_write(READY, b"\1")
    saves = 0

    def schedule(_cpu):
        nonlocal saves
        saves += 1
        return 1

    cpu.stub(db._SAVE_DELAY, effect=schedule)
    cases = ((False, 1, 0x87, 0x00), (True, 1, 0x8A, 0x8A), (False, 2, 0x8A, None))
    for index, (batched, profile, code, register) in enumerate(cases, 1):
        field = db.PROFILES + db.PROFILE_STRIDE * (profile - 1) + 0x5E
        board.sensor.events.clear()
        assert not board.pending_sensor()
        cached = cpu.byte(LOD_CHOICE)
        assert transfer(batched, make_packet(2, 2, 1, 0x08, profile, code)) == bytes((profile, code))
        assert cpu.byte(field) == code and saves == index
        assert board.pending_sensor() == (register is not None)
        assert not board.sensor.events and cpu.byte(LOD_CHOICE) == cached
        assert transfer(not batched, make_packet(2, 2, 1, 0x88, profile, 0)) == bytes((profile, code))
        assert saves == index and not board.sensor.events
        if register is not None:
            board.consume_sensor()
            assert board.sensor.events == [
                ("w", 0, 0x7F, 0x18, True),
                ("w", 0x18, 0x7A, register, True),
                ("w", 0x18, 0x7F, 0x00, True),
            ]
            assert board.sensor.page == 0 and cpu.byte(LOD_CHOICE) == code
        else:
            assert not board.pending_sensor() and cpu.byte(LOD_CHOICE) == cached
    return dict(result="PASS", reads=len(cases), writes=saves, active_spi_writes=2,
                inactive_saved=True)


def _verify_pair(mouse, metadata, receive, publish, make_packet, factory_mouse):
    from unicorn import UC_HOOK_CODE

    from superlamzu.config import protocol as p
    from superlamzu.config.product_version import version_bytes
    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_fps import TIMING_REGISTERS
    from superlamzu.sensors.pong_policy import MAILBOX, MAILBOX_BUSY, _PolicyReplay, replay_layout
    from superlamzu.sensors.pong_sensor_state import NATIVE_INGRESS, RF_LRS
    from superlamzu.targets.pong_zero import MOUSE_HEAP_INIT

    from . import pong_mouse_rf_checks as rf

    if not (metadata["allow_relay"] and "capabilities" in metadata and "product_version" in metadata):
        raise ValueError("PONG paired replay requires Mouse relay, CAPS and product version")

    with Arm(mouse, layout=replay_layout()) as cpu:
        if "ota_update" in metadata:
            cpu.uc.mem_map(metadata["ota_update"]["grtc"] & ~4095, 4096)
        timing = metadata.get("fps")
        board = _PolicyReplay(cpu)
        rf.prepare(cpu)
        received = []
        cpu.add_hook(UC_HOOK_CODE, lambda _uc, _address, *_: received.append((cpu.reg("lr"), cpu.reg("r1"))),
                     begin=NATIVE_INGRESS, end=NATIVE_INGRESS)

        fragment, length = 0x23020100, 0x23020200
        dequeue = _mouse_runtime(0x0E08AB24)
        reads = writes = wireless_retries = 0
        saved_result = None

        def transfer(batched, report, *, status=0xA1, interleave=False, retry=False):
            _, parts = receive(report, interleave=interleave)
            received.clear()
            _mouse_receive(cpu, parts, batched=batched)
            end = 6 + report[3]
            assert len(received) == 1 and received[0][0] in RF_LRS and received[0][1] == len(parts) * 4
            assert board.notified == 1
            assert bytes(cpu.uc.mem_read(MAILBOX, end)) == b"\xa0" + report[1:end]
            board.consume_report()
            assert not cpu.byte(MAILBOX_BUSY)
            response = bytes(cpu.uc.mem_read(MAILBOX, 64))
            assert response[:3] == bytes((status, 0, 2))
            assert response[4:6] == report[4:6]
            fragments = []
            while cpu.run(dequeue, 5, fragment, length):
                count = cpu.byte(length)
                assert 2 <= count <= 6
                fragments.append(bytes(cpu.uc.mem_read(fragment, count)))
                assert len(fragments) <= 13
            assert fragments and all(f[0] & 15 == 5 for f in fragments[:-1])
            assert fragments[-1][0] & 15 == 13
            assert b"".join(f[1:] for f in fragments) == response[:6 + response[3]]
            result = publish(report, fragments, via_radio=True, retry=retry)
            assert result == response[:6 + response[3]] + report[6 + response[3]:]
            return result[6:6 + result[3]]

        def roundtrip(batched, command, op, args, expected, *, profile=0,
                      status=0xA1, interleave=False, retry=False):
            nonlocal reads, writes, wireless_retries
            report = make_packet(2, 2 + len(args), p.GROUP, command, profile, op, *args)
            payload = transfer(batched, report, status=status, interleave=interleave, retry=retry)
            if op == p.CAPS:
                assert p.decode_capabilities(payload) == {
                    name: value for name, value in metadata["capabilities"].items() if name != "operation"}
            else:
                assert payload == expected
            if status == 0xA1:
                reads += command == p.GET
                writes += command == p.SET
            wireless_retries += retry

        polled, blocking = False, True
        for source in (polled, blocking):
            roundtrip(source, p.GET, p.CAPS, (), None)
            roundtrip(source, p.GET, p.PRODUCT_VERSION, (), bytes((0, p.PRODUCT_VERSION)) + version_bytes('PONG_ZERO'))

        if "debounce" in metadata:
            from superlamzu.inputs import pong_debounce as db

            cpu.uc.mem_write(db.PROFILES, factory_mouse.get(db._FACTORY_PROFILES, db._PROFILE_BYTES))
            cpu.stub(db._SAVE_DELAY, value=1)
            profile, op, fields = 1, p.DEBOUNCE, (3, 5, 17, 19)
            roundtrip(polled, p.GET, op, (), bytes((profile, *p.DB_FACTORY)), profile=profile)
            roundtrip(blocking, p.SET, op, fields, bytes((profile, *fields)), profile=profile, retry=True)
            roundtrip(polled, p.GET, op, (), bytes((profile, *fields)), profile=profile)

        custom_timing = (41, 7, 2)
        if timing:
            assert cpu.run(MOUSE_HEAP_INIT) == 0
            board.post_native_mode(4)
            board.consume_sensor()
            native = tuple(board.sensor.registers[field] for field in TIMING_REGISTERS)
            assert native == (20, 3, 2)
            wanted = custom_timing
            custom = p.CUSTOM_FPS_ID
            board.sensor.events.clear()
            roundtrip(polled, p.SET, p.FPS_CUSTOM, wanted,
                      bytes((0, p.FPS_CUSTOM, custom, 0, 1, *wanted, 0, 0, 0, 0)))
            assert board.pending_sensor() == 1 and not board.sensor.events
            board.consume_sensor()
            assert tuple(board.sensor.registers[field] for field in TIMING_REGISTERS) == wanted
            assert board.sensor.page == 0
            roundtrip(blocking, p.GET, p.FPS_CUSTOM, (),
                      bytes((0, p.FPS_CUSTOM, custom, custom, 0, *wanted, 0, 0, 0, 0)))
            roundtrip(blocking, p.SET, p.FPS, (0,), bytes((0, p.FPS, 0, 0, 1, 1)))
            board.consume_sensor()
            assert tuple(board.sensor.registers[field] for field in TIMING_REGISTERS) == native
            roundtrip(polled, p.GET, p.FPS, (), bytes((0, p.FPS, 0, 0, 0, 1)))
            roundtrip(blocking, p.SET, p.FPS_CUSTOM, wanted,
                      bytes((0, p.FPS_CUSTOM, custom, 0, 1, *wanted, 0, 0, 0, 0)))
            board.consume_sensor()
            assert tuple(board.sensor.registers[field] for field in TIMING_REGISTERS) == wanted

        if "recipe" in metadata:
            from superlamzu.sensors import pong_recipe

            op, version, caps = p.SENSOR_RECIPE, p.SENSOR_RECIPE_VERSION, metadata["recipe"]["supported"]
            assert caps == 0x0F

            def recipe_status(effect, control, state, mode=0, generation=0):
                return bytes((0, op, version, caps, effect, control, state, mode, generation, 0, 0, 0, 0))

            # Landing 450 ms, medium high-DPI smoothing, deadzone off, downshift suppressed.
            effect = 0x5A
            fields = ((12, 0x4D), (24, 0x54), (0, 0x78), (0, 0x79), (13, 0x4F), (6, 0x6B))
            values = (0x90, 0x90, 0x01, 0x9C, 0x81, 0x00)
            board.sensor.events.clear()
            roundtrip(polled, p.GET, op, (), recipe_status(0, 0, pong_recipe.STOCK))
            roundtrip(blocking, p.SET, op, (version, effect, 1),
                      recipe_status(effect, 1, pong_recipe.PENDING, generation=1))
            assert board.pending_sensor() == 1 and not board.sensor.events
            board.consume_sensor()
            spi_writes = {(bank, register, value) for kind, bank, register, value, ok in board.sensor.events
                          if kind == "w" and ok}
            assert all((*field, value) in spi_writes for field, value in zip(fields, values, strict=True))
            assert tuple(board.sensor.registers[field] for field in fields) == values
            assert board.sensor.fields() == (0x45, 0x57, 0x02, 0x57, 0x02) and board.sensor.page == 0
            assert board.sensor.committed_thresholds == (0x57, 0x02, 0x57, 0x02)
            roundtrip(polled, p.GET, op, (), recipe_status(effect, 1, pong_recipe.VERIFIED, 0x41, 1))

        if "saved_settings" in metadata:
            from superlamzu.config import pong_saved
            from superlamzu.config.pong_settings_checks import RECORD, RECORD_END, _mram

            op = p.SAVE_ADVANCED
            empty = b"\xff" * p.ADV_RECORD_BYTES
            stores = _mram(cpu, empty)
            written = [(address, address + 1) for address in range(RECORD, RECORD_END)]
            snapshot = pong_saved.encode_record(fps=custom, custom=custom_timing,
                                                landing=2, high_dpi=3, deadzone=1, downshift=1)
            restore = pong_saved.encode_record(fps=custom, custom=(29, 5, 5),
                                               landing=3, high_dpi=2, deadzone=3)
            assert snapshot[4:8] == bytes((11, 0x5A, custom, 4)) and snapshot[11] == 1
            assert restore[4:8] == bytes((11, 0xD3, custom, 0)) and restore[11] == 1
            board.sensor.events.clear()
            roundtrip(polled, p.GET, op, (), bytes((0, op, 0)) + empty)
            assert not stores
            roundtrip(polled, p.SET, op, (1,), bytes((0, op, 1)) + snapshot, retry=True)
            assert stores == written and bytes(cpu.uc.mem_read(RECORD, len(snapshot))) == snapshot
            roundtrip(blocking, p.GET, op, (), bytes((0, op, 1)) + snapshot, interleave=True)
            assert stores == written
            restore_args = (2, *restore)
            malformed = restore_args + (0,)
            roundtrip(blocking, p.SET, op, malformed, bytes((0, op, *malformed)), status=0xA2)
            assert stores == written and bytes(cpu.uc.mem_read(RECORD, len(snapshot))) == snapshot
            roundtrip(blocking, p.SET, op, restore_args, bytes((0, op, 1)) + restore)
            assert stores == written * 2 and bytes(cpu.uc.mem_read(RECORD, len(restore))) == restore
            roundtrip(polled, p.GET, op, (), bytes((0, op, 1)) + restore, interleave=True)
            assert stores == written * 2 and not board.pending_sensor() and not board.sensor.events
            saved_result = dict(reads=3, writes=2, rejected_tail_zero=True, readback_interleaves=2)

        lod_result = _verify_lod_pair(board, factory_mouse, make_packet, transfer)
    return reads, writes, wireless_retries, saved_result, lod_result


def verify(candidate, original, *, entry, factory_mouse=None, paired_mouse=None):
    """Replay vendor Feature -> worker -> native queue consumer on both images."""
    from contextlib import ExitStack

    from unicorn import UC_HOOK_CODE

    from superlamzu.config import protocol as p
    from superlamzu.host.cfg import native
    from superlamzu.platforms.emulation import Arm
    from superlamzu.targets.pong_zero import MOUSE

    from .pong_receiver_staging_checks import EGU, ReceiverReplay

    if not __debug__:
        raise RuntimeError("PONG receiver relay verification requires Python without -O")
    if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
        raise ValueError("PONG receiver relay entry is outside the APP tail")
    if (original.get(HOOK, 4) != HOOK_PREIMAGE or
            candidate.get(HOOK, 4) != assemble(f"b.w #{entry:#x}", HOOK)):
        raise ValueError("PONG receiver relay hook does not lead to its APP tail entry")

    hid_instance, hid_set, hid_get = native_rx.HID_INSTANCE, native_rx.HID_SET, native_rx.HID_GET
    source, destination, ack = 0x23018000, 0x23018100, 0x23018200
    report_buffer, pending, queue = native_rx.REPORT, native_rx.PENDING, native_rx.RADIO_QUEUE1
    init_queue = native_rx.RADIO_QUEUE_INIT
    ram = native_rx.receiver_runtime
    build_ack, retire_ack = ram(native_rx.ACK_BUILD), ram(native_rx.ACK_RETIRE)
    parse_uplink, rx_ring = ram(native_rx.RX_DECODER), native_rx.RX_RING
    thread, worker_release = native_rx.THREAD, native_rx.WORKER_END
    queue_wake, queue_wait = native_rx.WAKE, native_rx.WAIT
    link, native_copy, native_send = native_rx.RADIO_STATE, _COPY, native_rx.RADIO_ENQUEUE
    layout = native_rx.replay_layout()

    def packet(length, *, command=p.SET, group=p.GROUP, fill=0):
        # Only the emulator feeds invalid declared lengths into the stock HID handler.
        return bytes((0, 0, 2, length, group, command, 0, p.FPS)) + bytes((fill,)) * 56

    def pending_report(report):
        return b"\xa0" + report[1:]

    def hid(cpu, function, buffer, *, interleaved=False):
        if not interleaved:
            cpu.put32(layout.stack, buffer)
            return cpu.run(function, cpu.u32(hid_instance), 3, 0, 64)
        stack = layout.stack - 0x8000
        cpu.put32(stack, buffer)
        for reg, value in (("sp", stack), ("lr", cpu.stop | 1), ("r0", cpu.u32(hid_instance)),
                           ("r1", 3), ("r2", 0), ("r3", 64)):
            cpu.setreg(reg, value)
        cpu.uc.emu_start(function | 1, cpu.stop, count=20000)
        assert cpu.reg("pc") == cpu.stop
        return cpu.reg("r0")

    def exchange(cpu, report, *, connected=True, interleave=False):
        cpu.put32(link, int(connected))
        cpu.uc.mem_write(link + 4, bytes((int(connected),)))
        cpu.uc.mem_write(source, report)
        cpu.calls.clear()
        assert hid(cpu, hid_set, source) == 0
        if report[3] > 58:
            assert cpu.byte(pending) == 0 and not cpu.calls
            assert hid(cpu, hid_get, destination) == 64
            return bytes(cpu.uc.mem_read(destination, 64)), []
        assert cpu.byte(pending) == 1
        assert bytes(cpu.uc.mem_read(native_rx.SHADOW, 64)) == report
        cpu.ends.add(worker_release)
        try:
            if interleave:
                cpu.ends.add(native_copy)
                try:
                    cpu.run(thread)
                    assert cpu.reg("pc") == native_copy and not cpu.reg("primask")
                    assert cpu.byte(pending) == 1 and cpu.byte(queue + 1) == 1
                    assert bytes(cpu.uc.mem_read(report_buffer, 64)) == pending_report(report)
                finally:
                    cpu.ends.remove(native_copy)
                context = cpu.uc.context_save()
                try:
                    cpu.uc.mem_write(source, packet(2, group=0))
                    assert hid(cpu, hid_set, source, interleaved=True) == 0
                    assert hid(cpu, hid_get, destination, interleaved=True) == 64
                    assert bytes(cpu.uc.mem_read(destination, 64)) == pending_report(report)
                finally:
                    cpu.uc.context_restore(context)
                cpu.uc.emu_start(native_copy | 1, cpu.stop, count=20000)
            else:
                cpu.run(thread)
            assert cpu.reg("pc") == worker_release and cpu.byte(pending) == 0
        finally:
            cpu.ends.remove(worker_release)
        assert hid(cpu, hid_get, destination) == 64
        assert tuple(a for a, *_ in cpu.calls) == (queue_wake, queue_wait)
        assert not cpu.reg("basepri") and not cpu.reg("primask")
        parts = []
        while not cpu.byte(queue + 1):
            cpu.run(build_ack, ack)
            assert cpu.byte(ack) == 6
            part = bytes(cpu.uc.mem_read(ack + 2, 5))
            cpu.run(build_ack, ack)
            assert bytes(cpu.uc.mem_read(ack + 2, 5)) == part
            parts.append(part)
            assert cpu.run(retire_ack, 1) == 1
            assert len(parts) <= 25
        assert cpu.byte(queue + 1) == 1
        return bytes(cpu.uc.mem_read(destination, 64)), parts

    def expected(report, length):
        data = report[:6 + length]
        starts = range(0, len(data), 4)
        return [
            bytes((((index + 1) << 4 | (13 if offset == starts[-1] else 5)) & 0xFF,))
            + data[offset:offset + 4].ljust(4, b"\0")
            for index, offset in enumerate(starts)
        ]

    with ExitStack() as cleanup:
        built, stock = (cleanup.enter_context(Arm(image, layout=layout)) for image in (candidate, original))
        radio = ReceiverReplay(built)
        native_rx.replay_atomics(stock, receive=True)
        for cpu in (built, stock):
            cpu.stub(queue_wake)
            cpu.stub(queue_wait)
            cpu.put32(hid_instance, 0x23017500)
            cpu.run(init_queue, 1)
            assert cpu.byte(queue + 4) == 25 and cpu.byte(queue + 5) == 25
        reached = []
        for point in (entry, native_copy, native_send):
            built.add_hook(UC_HOOK_CODE, lambda _uc, address, *_: reached.append(address),
                           begin=point, end=point)
        lengths = 0
        for command in (p.GET, p.SET):
            request = packet(3, command=command)
            reached.clear()
            assert exchange(built, request, connected=False) == exchange(stock, request, connected=False)
            assert exchange(built, request, connected=False) == (b"\xa4" + request[1:], [])
            assert not reached
            for size in (0, 1, 59, 255):
                reached.clear()
                request = packet(size, command=command, fill=0xA7)
                rejected = b"\xa2" + (request[1:] if size <= 58 else request[1:3] + b"\0" + request[4:])
                assert exchange(built, request) == (rejected, [])
                assert reached == ([entry] if size <= 58 else [])
            for size in range(2, 59):
                reached.clear()
                request = packet(size, command=command)
                assert exchange(built, request) == (pending_report(request), expected(request, size))
                assert reached == [entry, native_copy, native_send]
                lengths += 1
            request = packet(3, command=command)
            assert exchange(stock, request) == (pending_report(request), expected(request, 2 if command == p.GET else 3))
            assert exchange(built, request) == (pending_report(request), expected(request, 3))

        # Ignore stale bytes beyond the declared length; the native fragmenter
        # zero-fills the final partial RF fragment.
        dirty = packet(3, fill=0xA7)
        assert exchange(built, dirty, interleave=True) == (pending_report(dirty), expected(dirty, 3))
        a0 = b"\xa0" + packet(3)[1:]
        assert exchange(built, a0, interleave=True) == (a0, expected(a0, 3))
        for group, command in ((0, p.SET), (p.GROUP, 0x88)):
            request = packet(3, group=group, command=command)
            assert exchange(built, request) == exchange(stock, request)
        lod_requests = tuple(native.pkt(2, 2, 1, command, 2, code)
                             for command, code in ((0x88, 0), (0x08, 0), (0x08, 0x8A)))
        for request in lod_requests:
            want = pending_report(request), expected(request, 2)
            assert exchange(built, request) == exchange(stock, request) == want
        cases = ()
        if factory_mouse is not None:
            cases = tuple(packet(size, command=command) for command in (p.GET, p.SET)
                          for size in range(2, 59)) + (dirty,)
            _verify_mouse_reassembly(factory_mouse, lambda data: exchange(built, data), cases)
        paired_reads = paired_writes = wireless_retries = 0
        paired_saved = paired_lod = None

        def publish(request, fragments, *, via_radio=False, retry=False):
            for index, data in enumerate(fragments):
                assert hid(built, hid_get, destination) == 64
                want = pending_report(request) if request[0] in (0, 0xA0) else request
                assert bytes(built.uc.mem_read(destination, 64)) == want
                write = built.byte(rx_ring)
                next_write = (write + 1) & 255
                if via_radio:
                    pid = built.byte(native_rx.RX_PID)
                    header = pid | (built.byte(native_rx.TX_SEQ) << 1)
                    frame = bytes((len(data) + 1, header)) + data
                    if retry and index == 0:
                        radio.receive_irq(frame, crc=False)
                        assert not built.u32(EGU) and built.byte(rx_ring) == write
                        assert built.byte(native_rx.RX_PID) == pid
                    ack = radio.receive_irq(frame)
                    assert ack[1] & 1 != pid and built.u32(EGU) == 1
                    if retry and index == 0:
                        duplicate_ack = radio.receive_irq(frame)
                        assert duplicate_ack[1] & 1 == ack[1] & 1 and not built.u32(EGU)
                else:
                    slot = rx_ring + 2 + (write & (native_rx.RX_DEPTH - 1)) * native_rx.RX_RECORD_BYTES
                    built.uc.mem_write(slot, bytes((len(data),)) + data)
                    built.uc.mem_write(rx_ring, bytes((next_write,)))
                assert built.byte(rx_ring) == next_write
                assert built.run(parse_uplink) == 1
                assert built.byte(rx_ring + 1) == built.byte(rx_ring)
                assert not built.reg("primask") and not built.reg("basepri")
            assert hid(built, hid_get, destination) == 64
            return bytes(built.uc.mem_read(destination, 64))

        from .pong_receiver_q5_checks import verify_decoder

        q5 = verify_decoder(lambda data: exchange(built, data), publish, pending_report)
        if paired_mouse is not None:
            from superlamzu.builds.hexfile import Image

            paired_reads, paired_writes, wireless_retries, paired_saved, paired_lod = _verify_pair(
                *paired_mouse, lambda data, **options: exchange(built, data, **options), publish,
                native.pkt, factory_mouse if factory_mouse is not None else Image(MOUSE.STOCK))
    return dict(result="PASS", lengths=lengths, rejected=8, disconnected=2, native_commands=2, interleaves=2,
                native_lod_downlinks=len(lod_requests), factory_mouse_reassembly=len(cases),
                paired_reads=paired_reads, paired_writes=paired_writes, paired_wireless_retries=wireless_retries,
                paired_saved=paired_saved, paired_lod=paired_lod,
                q5=q5, boundary="receiver HID worker through native fragment queue and ACK")
