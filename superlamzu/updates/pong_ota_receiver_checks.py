"""Replay exported PONG receiver OTA through its Feature callbacks and RF IRQs."""

from unicorn import UC_HOOK_CODE

from superlamzu.platforms.emulation import Arm
from superlamzu.radio import pong_receiver_native as native
from superlamzu.updates.pong_ota_receiver import SPEC, _RF_DEPTH, _RF_Q0, _RF_RECORD
from superlamzu.updates.receiver_ota_checks import ReceiverEndpoint, verify_transport


class PongReceiverEndpoint(ReceiverEndpoint):
    _FEATURE, _SEMAPHORE = 0x23018000, 0x23004CDC

    def __init__(self, image, *, bulk_entry=None):
        self.initialize(image, native.replay_layout(), SPEC, native.THREAD, cold_clear=native.COLD_CLEAR)
        cpu = self.cpu
        native.replay_atomics(cpu)
        cpu.put32(native.HID_INSTANCE, 0x23017500)
        self.notifications = 0
        self.bulk_entry = bulk_entry
        self.bulk_calls = 0
        self.bulk_requests = 0
        if bulk_entry is not None:
            if bulk_entry & 1 or bulk_entry not in image.mem:
                raise ValueError("PONG bulk command entry must be aligned and present in the exported image")

            def bulk_command(_uc, _pc, _size, _user):
                self.bulk_calls += 1

            cpu.add_hook(UC_HOOK_CODE, bulk_command, begin=bulk_entry, end=bulk_entry)
        for entry, delta in ((native.WAKE, 1), (native.WAIT, -1)):
            def service(_uc, _pc, _size, _user, delta=delta):
                assert cpu.reg("r0") == self._SEMAPHORE
                self.notifications += delta
                assert self.notifications in (0, 1)
                cpu.setreg("r0", 0)
                cpu.setreg("pc", cpu.reg("lr"))

            cpu.add_hook(UC_HOOK_CODE, service, begin=entry, end=entry)

    def _hid(self, handler):
        cpu = self.cpu
        cpu.put32(cpu.layout.stack, self._FEATURE)
        return cpu.run(handler, cpu.u32(native.HID_INSTANCE), 3, 0, 64)

    def command(self, report):
        assert len(report) == 64 and not self.reset_requested
        cpu = self.cpu
        bulk_calls = self.bulk_calls
        is_bulk = report[2] == 0 and report[4:6] == bytes((6, 0x7F))
        if is_bulk:
            self.bulk_requests += 1
        cpu.uc.mem_write(self._FEATURE, bytes(report))
        assert self._hid(native.HID_SET) == 0
        assert self.notifications == 1 and cpu.byte(native.PENDING) == 1
        cpu.run(self.usb_entry, count=100_000)
        assert not self.notifications and not cpu.byte(native.PENDING)
        if is_bulk and self.bulk_entry is not None:
            assert self.bulk_calls == bulk_calls + 1, "local group6 did not call the exported bulk handler"
        assert self._hid(native.HID_GET) == 64
        return bytes(cpu.uc.mem_read(self._FEATURE, 64))


def _verify_native_ownership(candidate, original):
    with Arm(candidate, layout=native.replay_layout()) as cpu:
        pointer = SPEC["pointer"]
        sentinel = b"\xa5\x5a\x01"
        cpu.uc.mem_write(pointer, sentinel)
        cpu.run(native.COLD_CLEAR, count=250000)
        assert cpu.uc.mem_read(pointer, 3) == bytes(3)

        for irq, key in ((44, "radio_vector"), (40, "slot_vector")):
            offset = 4 * (16 + irq)
            stock = original.u32(SPEC["vector_base"] + offset) & ~1
            entry = cpu.u32(0x23000000 + offset)
            assert stock == SPEC[key] and entry & 1 and (entry & ~1) in candidate.mem
            cpu.ends.add(stock)
            try:
                # The stock IRQ aligns SP itself, so the inactive shim must
                # deliver the raw exception stack and unchanged scratch state.
                reg = {"sp": cpu.layout.stack - 4, "lr": cpu.stop | 1, "ipsr": 16 + irq,
                       "r0": 0x11223344, "r1": 0x22334455, "r2": 0x33445566, "r3": 0x44556677,
                       "apsr": 0xa0000000, "primask": 1}
                for name, value in reg.items():
                    cpu.setreg(name, value)
                cpu.uc.emu_start(entry, cpu.stop, count=30)
                assert cpu.reg("pc") == stock
                assert {name: cpu.reg(name) for name in reg} == reg
            finally:
                cpu.ends.remove(stock)
        cpu.setreg("ipsr", 0)
        cpu.setreg("primask", 0)

        cpu.uc.mem_write(pointer, sentinel)
        cpu.run(native.RADIO_QUEUE_INIT, 0)
        assert cpu.byte(_RF_Q0 + 4) == _RF_DEPTH
        read, source = 0x23018000, 0x23018100
        put = native.receiver_runtime(0x0E0C5F60)
        peek = native.receiver_runtime(0x0E0C605C)
        retire = native.receiver_runtime(0x0E0C608C)
        for i in range(_RF_DEPTH):
            cpu.uc.mem_write(source, bytes((i,)) * (_RF_RECORD - 1))
            assert cpu.run(put, 0, source, _RF_RECORD - 1) == 1
        assert cpu.run(put, 0, source, _RF_RECORD - 1) == 0
        for i in range(_RF_DEPTH):
            assert cpu.run(peek, 0, read, _RF_RECORD) == 1
            expected = bytes((_RF_RECORD - 1,)) + bytes((i,)) * (_RF_RECORD - 1)
            assert cpu.uc.mem_read(read, _RF_RECORD) == expected
            assert cpu.run(retire, 0, 0, 0) == 1
        assert cpu.run(retire, 0, 0, 0) == 0
        assert cpu.uc.mem_read(pointer, 3) == sentinel


def verify_receiver(candidate, *, bulk_entry=None, original=None, local_entry=None, relay_entry=None,
                    factory_mouse=None):
    if not __debug__:
        raise RuntimeError("PONG receiver OTA replay requires Python without -O")
    endpoints = []

    def open_endpoint():
        endpoint = PongReceiverEndpoint(candidate, bulk_entry=bulk_entry)
        endpoints.append(endpoint)
        return endpoint

    result = verify_transport(open_endpoint)
    if bulk_entry is not None:
        calls = sum(endpoint.bulk_calls for endpoint in endpoints)
        requests = sum(endpoint.bulk_requests for endpoint in endpoints)
        if calls != requests:
            raise AssertionError(f"exported PONG bulk handler reached {calls}/{requests} commands")
        result["local_group6_dispatch"] = True
        result["bulk_handler_calls"] = calls
    else:
        result["local_group6_dispatch"] = False

    if original is not None:
        _verify_native_ownership(candidate, original)
        result["native_irq_passthrough"] = True
        result["native_queue_padding"] = _RF_DEPTH

    if local_entry is not None or relay_entry is not None:
        if original is None or local_entry is None or relay_entry is None:
            raise ValueError("PONG native-route verification requires original, local, and target2 entries")
        from superlamzu.builds.hexfile import Image
        from superlamzu.radio import pong_receiver_relay, pong_receiver_version
        from superlamzu.targets.pong_zero import MOUSE

        local = pong_receiver_version.verify(candidate, original, entry=local_entry)
        relay = pong_receiver_relay.verify(
            candidate, original, entry=relay_entry,
            factory_mouse=Image(MOUSE.STOCK) if factory_mouse is None else factory_mouse)
        result["native_local_dispatch"] = local
        result["target2_relay"] = relay
    return result
