"""PONG CPURAD's local vendor Feature dispatcher in APP tail space."""

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as p
from superlamzu.config.product_version import reply_lines, version_bytes
from superlamzu.targets.pong_zero import RECEIVER_VERSION_SITES

from . import pong_receiver_native as native


HOOK = 0x0E0B2748
HOOK_PREIMAGE = RECEIVER_VERSION_SITES[HOOK]
_LOCAL_RELEASE = native.LOCAL_REPLY
_RUNTIME_COPIES = native.RUNTIME_COPIES


def _read(image, address, length):
    try:
        return bytes(image.mem[a] for a in range(address, address + length))
    except KeyError as error:
        raise ValueError(f"PONG receiver image has undefined byte {error.args[0]:#x}") from None


def _guard(image, address, preimage):
    if _read(image, address, len(preimage)) != preimage:
        raise ValueError(f"PONG receiver preimage changed at {address:#x}")


def _dispatch_branches(entry):
    return assemble(f"b.w #{entry:#x}", HOOK)


def install(builder, *, link_handler=None, channel_handler=None, bulk_handler=None, fine_handler=None):
    """Wire receiver-local operations without changing group0 or target2 dispatch."""
    _guard(builder.image, HOOK, HOOK_PREIMAGE)
    if builder.extension_range is None:
        builder.prepare()
    routes, handlers, bulk_select = [], [], []
    for op, name, handler in ((p.LINK_POLICY, "link", link_handler), (p.CUSTOM5, "channels", channel_handler),
                              (p.FINE_SOF, "fine", fine_handler)):
        if handler is None:
            continue
        if handler not in builder.symbols.values():
            raise ValueError(f"PONG receiver {name} handler must be emitted by this Builder")
        routes.extend((f"cmp.w r3,#{op << 8}", f"beq {name}"))
        handlers.extend((f"{name}:", "mov r0,r4", "ldrb r1,[r4,#3]", f"bl #{handler:#x}",
                         "cbz r0,invalid", "strb r0,[r4,#3]", "b.n ack"))
    if bulk_handler is not None:
        from superlamzu.updates.ota_protocol import RX_COMMAND, RX_GROUP

        if bulk_handler not in builder.symbols.values():
            raise ValueError("PONG receiver bulk handler must be emitted by this Builder")
        bulk_select = [f"cmp r3,#{RX_GROUP}", "bne slz1", "ldrb r3,[r4,#2]", "cbnz r3,unsupported",
                       "ldrb r3,[r4,#5]", f"cmp r3,#{RX_COMMAND}", "bne unsupported",
                       "mov r0,r4", f"bl #{bulk_handler:#x}", "b.n ack", "slz1:"]
    # Native target2 has already branched away. r5 owns the local report;
    # group0 still runs its separate native worker and publishes native A1.
    entry = builder.code("pong_receiver_product_version", [
        "ldrb r3,[r5,#4]", "cbnz r3,extension", f"b.w #{HOOK + 4:#x}",
        "extension:", "mov r4,r5",
        *bulk_select,
        f"cmp r3,#{p.GROUP}", "bne unsupported",
        "ldrb r3,[r4,#2]", "cbnz r3,unsupported",
        "ldrh r3,[r4,#6]", *routes, f"cmp.w r3,#{p.PRODUCT_VERSION << 8}", "bne unsupported",
        "ldrb r3,[r4,#5]", f"cmp r3,#{p.GET}", "bne invalid",
        "ldrb r3,[r4,#3]", "cmp r3,#2", "bne invalid",
        *reply_lines('PONG_ZERO'), "b.n ack", *handlers,
        "unsupported:", "movs r3,#0xa3", "b.n store",
        "invalid:", "movs r3,#0xa2",
        "store:", f"b.w #{_LOCAL_RELEASE:#x}",
        "ack:", "movs r3,#0xa1", "b.n store", ".ltorg",
    ])
    builder.patch(HOOK, HOOK_PREIMAGE, _dispatch_branches(entry), "PONG CPURAD local vendor Feature dispatch")
    return dict(operation=p.PRODUCT_VERSION, version=list(version_bytes('PONG_ZERO')))


def verify(candidate, original, *, entry, retired_sync=False):
    """Replay the real local worker and native RF paths with a tail-resident handler."""
    from contextlib import ExitStack

    from superlamzu.platforms.emulation import Arm
    from superlamzu.targets.pong_zero import MOUSE_APP_PID, USB_VID

    if not __debug__:
        raise RuntimeError("PONG receiver version verification requires Python without -O")
    if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
        raise ValueError("PONG receiver product version entry is outside the APP tail")
    _guard(candidate, HOOK, _dispatch_branches(entry))
    _guard(original, 0x0E0BC28C, bytes.fromhex("e0320023e84e0023fc610c0ea0070023e0320023bc360c0e"))
    reports = native.REPORT
    pending = native.PENDING
    source, response = 0x23018000, 0x23018100
    hid_instance = native.HID_INSTANCE
    thread, queue_wake, queue_wait = native.THREAD, native.WAKE, native.WAIT
    thread_round_end = native.WORKER_END
    hid_set, hid_get = native.HID_SET, native.HID_GET
    layout = native.replay_layout()

    def packet(target=0, group=p.GROUP, command=p.GET, profile=0, op=p.PRODUCT_VERSION, size=2,
               status=0, padding=bytes(56)):
        return bytes((status, 0, target, size, group, command, profile, op)) + padding

    def hid(cpu, entry, address, size=64):
        cpu.put32(layout.stack, address)
        return cpu.run(entry, cpu.u32(hid_instance), 3, 0, size)

    def request(cpu, data):
        cpu.uc.mem_write(source, data)
        cpu.calls.clear()
        assert hid(cpu, hid_set, source) == 0
        if data[3] > 58:
            assert bytes(cpu.uc.mem_read(reports, 64)) == b"\xa2" + data[1:3] + b"\0" + data[4:]
            assert cpu.byte(pending) == 0 and not cpu.calls
            return False
        assert bytes(cpu.uc.mem_read(reports, 64)) == b"\xa0" + data[1:]
        assert cpu.byte(pending) == 1
        assert [call[0] for call in cpu.calls] == [queue_wake]
        return True

    def reply(cpu):
        assert hid(cpu, hid_get, response) == 64
        return bytes(cpu.uc.mem_read(response, 64))

    def exchange(cpu, data):
        if not request(cpu, data):
            return reply(cpu)
        cpu.ends.add(thread_round_end)
        try:
            cpu.run(thread)
        finally:
            cpu.ends.remove(thread_round_end)
        assert cpu.byte(pending) == 0
        assert [call[0] for call in cpu.calls] == [queue_wake, queue_wait]
        return reply(cpu)

    def result(request, status):
        if request[3] > 58:
            return b"\xa2" + request[1:3] + b"\0" + request[4:]
        if status != 0xA1:
            return bytes((status,)) + request[1:]
        return bytes((0xA1, *request[1:3], 5, *request[4:8])) + version_bytes('PONG_ZERO') + request[11:]

    commands = [(packet(), 0xA1), (packet(status=0xA0, padding=bytes(range(56))), 0xA1)]
    commands.extend((packet(size=n), 0xA2) for n in (0, 1, 3, 58, 59, 255))
    commands.extend((packet(command=c), 0xA2) for c in (p.SET, 0x81))
    commands.extend((d, 0xA3) for d in (packet(target=1), packet(target=3), packet(group=2),
                                       packet(profile=1), packet(op=p.CAPS)))
    if retired_sync:
        commands.extend((packet(command=command, op=op, size=size), 0xA3)
                        for op in (p.FINE_SOF, p.LINK_POLICY) for command, size in ((p.GET, 2), (p.SET, 4)))
    stock_requests = (packet(group=0, command=0x80, size=1), packet(group=0, command=0x81, size=7),
                      packet(group=0, command=0x32), packet(group=5), packet(target=2))
    with ExitStack() as stack:
        stock = stack.enter_context(Arm(original, layout=layout))
        built = stack.enter_context(Arm(candidate, layout=layout))
        for cpu in (stock, built):
            from superlamzu.inputs.button_resync_checks import _atomics

            _atomics(cpu, [(0x0E0B3E80, 0x0E0B3E88)])
            cpu.stub(queue_wake)
            cpu.stub(queue_wait)
            cpu.put32(hid_instance, 0x23017500)
            cpu.uc.mem_write(source, packet())
            assert hid(cpu, hid_set, source, 63) == (-134 & 0xFFFFFFFF)
            assert cpu.byte(pending) == 0 and not cpu.calls
        for request_data, expected in commands:
            assert exchange(built, request_data) == result(request_data, expected), request_data[:8]
        assert exchange(stock, packet()) == result(packet(), 0xA3)
        for data in stock_requests:
            assert exchange(built, data) == exchange(stock, data), data[:8]

        # Binding metadata is returned even without a live peer; the target2
        # product query separately requires native RF admission.
        binding = packet(target=1, group=0, command=0x8B, profile=2, op=0, size=6)
        bound_config = native.BOUND
        bindings = ((1, USB_VID, MOUSE_APP_PID), (1, 0x37B0, 0x0040),
                    (0, USB_VID, MOUSE_APP_PID), (0, 0, 0))
        for bound, vid, pid in bindings:
            want = bytes((0xA1, 0, 1, 6, 0, 0x8B, 2, bound)) + vid.to_bytes(2, "big") + pid.to_bytes(2, "big")
            for cpu in (stock, built):
                cpu.uc.mem_write(bound_config, bytes((bound, 0)) + vid.to_bytes(2, "little") + pid.to_bytes(2, "little"))
                assert exchange(cpu, binding) == want.ljust(64, b"\0")

        # The original mailbox is still busy and reports A0 until all product
        # version fields have been written. A second SET cannot replace it.
        data = packet()
        request(built, data)
        ack = _LOCAL_RELEASE
        built.ends.add(ack)
        built.run(thread)
        built.ends.remove(ack)
        assert built.reg("pc") == ack
        assert built.byte(pending) == 1 and built.byte(reports) == 0xA0
        context = built.uc.context_save()
        for callback, address, expected in ((hid_get, response, 64), (hid_set, source, 0)):
            if callback == hid_set:
                built.uc.mem_write(source, packet(group=0))
            irq_stack = layout.stack - 0x8000
            built.put32(irq_stack, address)
            for reg, value in (("sp", irq_stack), ("lr", built.stop | 1),
                               ("r0", built.u32(hid_instance)), ("r1", 3), ("r2", 0), ("r3", 64)):
                built.setreg(reg, value)
            built.uc.emu_start(callback | 1, built.stop, count=20000)
            assert built.reg("pc") == built.stop and built.reg("r0") == expected
        assert bytes(built.uc.mem_read(response, 64)) == b"\xa0" + result(data, 0xA1)[1:]
        assert [call[0] for call in built.calls] == [queue_wake, queue_wait]
        built.uc.context_restore(context)
        built.ends.add(thread_round_end)
        built.uc.emu_start(built.reg("pc") | 1, built.stop, count=20000)
        assert built.reg("pc") == thread_round_end and built.byte(pending) == 0
        built.ends.remove(thread_round_end)
        assert reply(built) == result(data, 0xA1)

    from .pong_receiver_channel_checks import verify_stock

    return dict(result="PASS", commands=len(commands), native_commands=len(stock_requests),
                native_binding_cases=len(bindings), interleaves=1, version=list(version_bytes('PONG_ZERO')),
                retired_sync_routes=4 if retired_sync else 0,
                **verify_stock(candidate, original))
