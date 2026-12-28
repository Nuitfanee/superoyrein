"""Replay the exported PONG vendor request, native journal, and RF selection."""

from binascii import crc_hqx
from struct import pack

from unicorn import UC_HOOK_MEM_WRITE

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as p
from superlamzu.host.performance import decode_page
from superlamzu.platforms.emulation import Arm

from . import pong_receiver_channels as channels, pong_receiver_hop_nv as nv
from . import pong_receiver_native as native


_PAGE = nv.SLOT0 & ~0xFFF
_CUSTOM = bytes((80, 3, 68, 41, 17))
_SLOT_LIMIT = nv.SLOT0 + nv.RECORD_BYTES
_BOOT_SETTINGS_WQ = 0x0E0B3098


def verify_stock(candidate, original):
    """Compare native generation, connection advertisement and tuning on .11."""
    generator, advertise, tune = 0x0E0C4A40, 0x0E0C57EA, 0x0E0C4F04
    table, seed, seed_shadow = 0x23008636, 0x230062E8, 0x23003680
    mode, search, bands = 0x230062FA, 0x23003B50, 0x0E0C6A35
    radio, index = 0x5302C000, 0x230074FA
    native.guard(original, {
        generator: bytes.fromhex("00222de9f04f16464b4bdff8"),
        advertise: bytes.fromhex("fff729f9ad232a4aa372ab7b"),
        tune: bytes.fromhex("38b5504c94f889114b1e072b"),
    }, "native channel replay")
    rows = []
    for row in range(5):
        raw = original.get(bands + row * 11, 11)
        rows.append(raw[1:1 + raw[0]])
    ram = native.receiver_runtime
    with Arm(original, layout=native.replay_layout()) as s, Arm(candidate, layout=native.replay_layout()) as c:
        logs = {cpu: [] for cpu in (s, c)}
        for cpu, writes in logs.items():
            def log(_uc, _access, address, length, value, _user, *, writes=writes):
                writes.append((address, length, value))
            cpu.add_hook(UC_HOOK_MEM_WRITE, log, begin=table, end=table + 4)
            cpu.uc.mem_map(radio, 0x1000)

        generation_cases = 0
        for search_mode in (0, 1, 2):
            for searches in (bytes((10, 54, 25, 77, 2, 30)), bytes((25, 64, 19, 45, 50, 80))):
                for start in (0, 1, 0x12345678, 0xDEADBEEF):
                    states = []
                    for cpu, writes in logs.items():
                        writes.clear()
                        cpu.uc.mem_write(mode, bytes((search_mode,)))
                        cpu.uc.mem_write(search, searches)
                        cpu.put32(seed, start)
                        states.append((cpu.run(ram(generator), count=200000), cpu.u32(seed), cpu.u32(seed_shadow),
                                       bytes(cpu.uc.mem_read(table, 5)), tuple(writes)))
                    assert states[0] == states[1], (search_mode, searches.hex(), start)
                    assert all(offset in row for offset, row in zip(states[0][3], rows))
                    generation_cases += 1

        for search_mode in (0, 1):
            packets = []
            for cpu in logs:
                state = native.RADIO_STATE
                dma = state + 0x89
                cpu.uc.mem_write(mode, bytes((search_mode,)))
                cpu.uc.mem_write(search, bytes((10, 54, 25, 77)))
                cpu.put32(seed, 0x12345678)
                for register, value in (("r4", state), ("r5", mode - 14), ("r6", dma)):
                    cpu.setreg(register, value)
                end = ram(0x0E0C583C)
                cpu.ends.add(end)
                cpu.run(ram(advertise), count=200000)
                cpu.ends.remove(end)
                assert cpu.reg("pc") == end and cpu.u32(radio + 0xED0) == dma and cpu.u32(radio) == 1
                wire = bytes(cpu.uc.mem_read(dma, 8))
                active = bytes(cpu.uc.mem_read(table, 5))
                assert wire == bytes((11, 0xAD, search_mode)) + active
                packets.append(wire)
                cpu.uc.mem_write(state + 0x189, b"\x08")
                cpu.uc.mem_write(index, b"\0")
                cpu.put32(0x230064B8, 1)
                cpu.put32(0x230064BC, 0)
                for i in (1, 2, 3, 4, 0):
                    cpu.run(ram(tune))
                    assert cpu.byte(index) == i and cpu.u32(radio + 0x708) == active[i]
            assert packets[0] == packets[1]
    return dict(native_generation=generation_cases, native_handshakes=2, native_rotation_writes=10)


class JournalReplay(channels._ChannelReplay):
    def __init__(self, cpu, metadata):
        super().__init__(cpu, metadata)
        cpu.uc.mem_map(_PAGE, 0x1000)
        page = bytearray(bytes(range(256)) * 16)
        page[0:2] = b"\x60\0"
        page[80:82] = crc_hqx(page[:20], 0xFFFF).to_bytes(2, "little")
        page[0x800:0x802] = b"\x10\0"
        page[0x804:0x806] = crc_hqx(page[0x800:0x801], 0xFFFF).to_bytes(2, "little")
        start = nv.SLOT0 - _PAGE
        page[start:start + nv.RECORD_BYTES] = b"\xff" * nv.RECORD_BYTES
        self.initial = bytes(page)
        cpu.uc.mem_write(_PAGE, self.initial)
        cpu.stub(_BOOT_SETTINGS_WQ)
        cpu.stub(native.WAKE)
        cpu.stub(native.WAIT)
        self.writes = []

        def record_write(_uc, _access, address, size, _value, _user):
            self.writes.append((address, size, cpu.reg("primask")))

        cpu.add_hook(UC_HOOK_MEM_WRITE, record_write, begin=_PAGE, end=_PAGE + 0xFFF)

    def cold(self, *, heap=True):
        a = self.cpu
        a.run(native.COLD_CLEAR, count=250000)
        if self.metadata["follow"] and heap:
            from . import pong_receiver_fine as fine

            a.run(fine.HEAP_INIT)
        end = nv.BOOT_CALL + 4
        a.ends.add(end)
        a.run(nv.BOOT_CALL)
        a.ends.remove(end)
        assert a.reg("pc") == end
        a.run(native.RADIO_INIT)
        assert bytes(a.uc.mem_read(0x23004F00, 96)) == self.initial[:96]
        assert bytes(a.uc.mem_read(0x23004EF0, 16)) == self.initial[0x800:0x810]
        self.configure()
        return self.status()

    def request(self, *, command=p.GET, op=p.CUSTOM5, args=b"", profile=0, target=0):
        cpu = self.cpu
        # These 64-byte HID buffers must not share the compact helper's
        # 32-byte output scratch addresses.
        source, out = 0x23018100, 0x23018200
        instance = 0x23017500
        cpu.put32(native.HID_INSTANCE, instance)
        raw = bytes((0, 0, target, 2 + len(args), p.GROUP, command, profile, op)) + args
        cpu.uc.mem_write(source, raw.ljust(64, b"\0"))
        cpu.put32(cpu.layout.stack, source)
        assert cpu.run(native.HID_SET, instance, 3, 0, 64) == 0 and cpu.byte(native.PENDING)
        cpu.ends.add(native.WORKER_END)
        cpu.run(native.THREAD)
        cpu.ends.remove(native.WORKER_END)
        assert cpu.reg("pc") == native.WORKER_END and not cpu.byte(native.PENDING)
        cpu.put32(cpu.layout.stack, out)
        assert cpu.run(native.HID_GET, instance, 3, 0, 64) == 64
        return bytes(cpu.uc.mem_read(out, 64))

    def status(self, args=None):
        command = p.GET if args is None else p.SET
        raw = self.request(command=command, op=p.CUSTOM5, args=args or b"")
        assert raw[:8] == bytes((0xA1, 0, 0, p.HOP_STATUS_BYTES, p.GROUP, command, 0, p.CUSTOM5)), raw.hex()
        return p.decode_hop_status(raw[6:31])

    def link_policy(self, mode=None, expected=0xA1):
        command = p.GET if mode is None else p.SET
        raw = self.request(command=command, op=p.LINK_POLICY,
                           args=bytes((p.LINK_POLICY_VERSION, 0)) + (bytes((mode,)) if mode is not None else b""))
        assert raw[0] == expected, raw.hex()
        if raw[0] == 0xA1:
            assert raw[1:8] == bytes((0, 0, 16, p.GROUP, command, 0, p.LINK_POLICY))
            state = decode_page(raw[6:22], 0, True, 0)
            assert state["capabilities"] == 0x29
            return state

    def contents(self):
        return bytes(self.cpu.uc.mem_read(nv.SLOT0, nv.RECORD_BYTES))

    def check_bounds(self):
        actual = bytes(self.cpu.uc.mem_read(_PAGE, len(self.initial)))
        start = nv.SLOT0 - _PAGE
        end = _SLOT_LIMIT - _PAGE
        assert actual[:start] == self.initial[:start] and actual[end:] == self.initial[end:]
        assert all(n == 1 and not masked and nv.SLOT0 <= a < _SLOT_LIMIT for a, n, masked in self.writes)


def _want(status, selection, reason="ok"):
    mhz = [p.HOP_BASE_MHZ + offset for offset in selection]
    assert status["requested_mhz"] == status["saved_mhz"] == mhz and status["command_reason"] == reason, status


def _failure_paths(replay):
    a = replay.cpu
    _want(replay.status(b"\x01" + _CUSTOM), _CUSTOM)
    slots = replay.contents()
    for args, reason in ((b"\1" + _CUSTOM[:4] + _CUSTOM[:1], "duplicate-frequency"),
                         (b"\1\x02" + _CUSTOM[1:], "out-of-range"),
                         (b"\1" + p.HOP_PRESET_TABLE, "out-of-range")):
        _want(replay.status(args), _CUSTOM, reason)
    for command, args in ((p.SET, b""), (p.SET, b"\0" + _CUSTOM), (p.SET, b"\1" + _CUSTOM[:4]),
                          (p.SET, b"\2"), (p.GET, b"\0")):
        assert replay.request(command=command, op=p.CUSTOM5, args=args)[0] == 0xA2
    for profile, target in ((1, 0), (0, 1)):
        assert replay.request(op=p.CUSTOM5, profile=profile, target=target)[0] == 0xA3
    assert slots == replay.contents()
    replay.configure(search=bytes((39, 12, 25, 77)))
    _want(replay.status(b"\1" + _CUSTOM), _CUSTOM, "near-search-channel")
    replay.generate()
    stock = replay.status()
    assert stock["active"] == "stock" and stock["generation_reason"] == "near-search-channel"
    replay.configure(mode=channels.SEARCH_MODES)
    _want(replay.status(b"\1" + _CUSTOM), _CUSTOM, "unknown-search-mode")
    replay.configure()
    assert replay.generate()[3] == _CUSTOM
    _want(replay.cold(), _CUSTOM)
    for cutoff, result in ((1, -22), (14, 0)):
        def torn(cpu):
            dst = nv.MRAM_BASE + cpu.reg("r1")
            assert dst == nv.SLOT0 + nv.SLOT_BYTES and cpu.reg("r3") == nv.SLOT_BYTES
            assert not cpu.reg("primask")
            cpu.uc.mem_write(dst, bytes(cpu.uc.mem_read(cpu.reg("r2"), cutoff)))
            return result

        a.stub(nv.NATIVE_WRITE, effect=torn)
        try:
            _want(replay.status(b"\1" + _CUSTOM[::-1]), _CUSTOM, "storage-failure")
        finally:
            del a.stubs[nv.NATIVE_WRITE]
        _want(replay.cold(), _CUSTOM)


def _interleaves(replay):
    a, command = replay.cpu, replay.metadata["command"]
    report = replay.SET

    def setup(op, args, expected):
        a.uc.mem_write(report, bytes((0xA0, 0, 0, 2 + len(args), p.GROUP, op, 0, p.CUSTOM5)) + args)
        return report, expected

    replay.configure()
    _want(replay.status(b"\1" + _CUSTOM), _CUSTOM)
    assert a.preempt((channels.ram(channels.GENERATOR), ()),
                     (command, setup(p.GET, b"", 2)), channels.ram(0x0E0C4A9C))
    reply = p.decode_hop_status(bytes(a.uc.mem_read(report + 6, p.HOP_STATUS_BYTES)))
    _want(reply, _CUSTOM)
    assert reply["active"] == "generating" and not reply["active_mhz"]

    assert a.preempt((command, setup(p.SET, b"\1" + _CUSTOM[::-1], 8)),
                     (channels.ram(channels.GENERATOR), ()), nv.NATIVE_WRITE)
    reply = p.decode_hop_status(bytes(a.uc.mem_read(report + 6, p.HOP_STATUS_BYTES)))
    _want(reply, _CUSTOM[::-1])
    assert reply["active_mhz"] == [p.HOP_BASE_MHZ + value for value in _CUSTOM]
    assert replay.generate()[3] == _CUSTOM[::-1]


def _link_storage(replay):
    from . import pong_receiver_fine as fine
    from .pong_receiver_staging_checks import PERIOD, ReceiverReplay
    from .sync_peer import ECHO_ON, HELLO

    assert "saved" not in replay.link_policy()
    first = replay.contents()
    for mode in range(5):
        replay.link_policy(mode, expected=0xA2)
    assert replay.contents() == first
    _want(replay.status(b"\1" + _CUSTOM), _CUSTOM)
    _want(replay.cold(), _CUSTOM)
    link = replay.link_policy()
    assert "saved" not in link and not link["requested"]
    assert replay.generate()[3] == _CUSTOM
    journal = replay.contents()
    cpu = replay.cpu
    radio = ReceiverReplay(cpu)
    cpu.uc.mem_write(fine.RATE, b"\x80")
    cpu.uc.mem_write(PERIOD, pack("<H", 125))
    cpu.stub(0x0E0BBF50)  # Native watchdog sleep between thread iterations.
    end = fine.STARTUP + 4
    cpu.ends.add(end)
    try:
        cpu.run(fine.STARTUP)
        assert cpu.reg("pc") == end
    finally:
        cpu.ends.remove(end)

    def upstream(echo):
        header = echo | cpu.byte(native.RX_PID) | (cpu.byte(native.TX_SEQ) << 1)
        return radio.receive_irq(pack("<BBBBhh", 7, header, 2, 0, 13, -9))

    hello = upstream(0)
    assert hello[0] == 2 and hello[1] & 0xFC == HELLO and hello[2] == 0xA8
    assert not replay.link_policy()["requested"]
    upstream(ECHO_ON)
    assert replay.link_policy()["requested"] and replay.contents() == journal
    _want(replay.cold(), _CUSTOM)
    assert not replay.link_policy()["requested"] and replay.contents() == journal


def _recency(replay):
    def seal(selection, sequence):
        fields = selection + bytes((sequence,))
        crc = crc_hqx(fields, 0xFFFF).to_bytes(2, "little")
        inverse = bytes(b ^ 0xFF for b in fields[:4] + crc + fields[4:])
        return fields + crc + inverse

    a = replay.cpu
    first = seal(_CUSTOM, 254)
    newest = seal(_CUSTOM[::-1], 255)
    a.uc.mem_write(nv.SLOT0, first + newest)
    _want(replay.cold(), _CUSTOM[::-1])
    _want(replay.status(b"\1" + _CUSTOM), _CUSTOM)
    assert replay.contents() == seal(_CUSTOM, 1) + newest
    _want(replay.cold(), _CUSTOM)

    # A correctly sealed but intrinsically invalid table cannot win selection.
    invalid = _CUSTOM[:4] + _CUSTOM[:1]
    a.uc.mem_write(nv.SLOT0, seal(invalid, 1) + newest)
    _want(replay.cold(), _CUSTOM[::-1])


def verify(candidate, original, *, metadata, mouse=None):
    """Exercise the public command on the exported, role-specific Builder image."""
    from .pong_receiver_hop_nv import _GUARDS
    from .pong_receiver_queue_checks import verify_radio_ownership

    if not __debug__:
        raise RuntimeError("PONG channel verification requires Python without -O")
    channels.native_guards(original)
    assert candidate.get(channels.GENERATOR, 8) == channels.hook_bytes(metadata)
    assert original.get(nv.BOOT_CALL, 4) == _GUARDS[nv.BOOT_CALL][:4]
    assert candidate.get(nv.BOOT_CALL, 4) == assemble(f"bl #{metadata['boot']:#x}", nv.BOOT_CALL)
    layout = native.replay_layout()
    rotations, stock_cases = 0, 0
    with Arm(original, layout=layout) as s, Arm(candidate, layout=layout) as c:
        stock, actual = channels._ChannelReplay(s), JournalReplay(c, metadata)
        _want(actual.cold(), b"")
        for mode in (0, 1, 2):
            for seed in (0, 1, 0xDEADBEEF):
                stock.configure(mode, seed=seed)
                actual.configure(mode, seed=seed)
                assert actual.generate() == stock.generate()
                stock_cases += 1
        actual.configure()
        _failure_paths(actual)
        _interleaves(actual)
        for selection, request in ((_CUSTOM, _CUSTOM), (p.HOP_PRESET_TABLE, p.HOP_PRESET_SELECTOR)):
            for mode in (0, 1):
                actual.configure(mode)
                _want(actual.status(b"\1" + request), selection)
                before = actual.contents()
                _want(actual.status(b"\1" + request), selection)
                assert before == actual.contents()
                wire = actual.advertise()
                assert wire[:8] == bytes((11, 0xAD, mode)) + selection
                assert actual.rotations() == list(selection[1:] + selection[:1])
                if mouse is not None:
                    channels._paired_mouse(mouse, wire, selection)
                rotations += 5
            _want(actual.cold(), selection)
        _want(actual.status(b"\0"), b"")
        _want(actual.cold(), b"")
        if metadata["follow"]:
            _link_storage(actual)
        _recency(actual)
        c.uc.mem_write(nv.SLOT0, b"\xa5" * nv.RECORD_BYTES)
        _want(actual.cold(), b"")
        actual.check_bounds()
        verify_radio_ownership(s, channels._PADS)
    with Arm(candidate, layout=layout) as exported:
        verify_radio_ownership(exported, channels._PADS)
    return dict(result="PASS", public_operation=True, native_seed_cases=stock_cases, native_rotation_writes=rotations,
                stationary_set=True, cold_boot=True, torn_writes=2, interleaves=2, invalid_envelope=True,
                paired_mouse=mouse is not None, port_policy_storage=bool(metadata["saved_link"]),
                native_cold_a8=metadata["follow"],
                sequence_wrap=True, intrinsic_validation=True, persistence="save-on-set",
                guarded_storage_bytes=nv.RECORD_BYTES)
