"""Replay the exported PONG vendor request, native journal, and RF selection."""

from binascii import crc_hqx

from unicorn import UC_HOOK_MEM_WRITE

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as p
from superlamzu.platforms.emulation import Arm

from . import receiver_channels as channels, receiver_hop_nv as nv, receiver_native as n
from .receiver_checks import FeatureReplay, run_until
from .receiver_channels import AD, AD_DMA, AD_READY, GENERATOR, MODE, ROTATE, SEARCH, SEED, SEED_SHADOW, SNAPSHOT_BYTES, TABLE, ram
from .receiver_ota import PADDING as OTA_PADS


_PAGE = nv.SLOT0 & ~0xFFF
_CUSTOM = bytes((80, 3, 68, 41, 17))
_SLOT_LIMIT = nv.SLOT0 + nv.RECORD_BYTES
_BOOT_SETTINGS_WQ = 0x0E0B2DF4


class _ChannelReplay:
    SET, GET = 0x23017E01, 0x23017E21
    SEARCHES = bytes((10, 54, 25, 77))
    RADIO = 0x5302C000

    def __init__(self, cpu, metadata=None):
        self.cpu, self.metadata = cpu, metadata
        cpu.uc.mem_map(self.RADIO, 0x1000)

    def configure(self, mode=0, search=SEARCHES, seed=1):
        self.cpu.uc.mem_write(MODE, bytes((mode,)))
        self.cpu.uc.mem_write(SEARCH, search)
        self.cpu.put32(SEED, seed)

    def snapshot(self):
        c = self.cpu
        assert c.run(self.metadata["snapshot"], self.GET) == 0
        return bytes(c.uc.mem_read(self.GET, SNAPSHOT_BYTES))

    def generate(self):
        c = self.cpu
        result = c.run(ram(GENERATOR), count=200000)
        return result, c.u32(SEED), c.u32(SEED_SHADOW), self.table()

    def table(self):
        return bytes(self.cpu.uc.mem_read(TABLE, 5))

    def advertise(self):
        c = self.cpu
        c.uc.mem_write(AD_DMA, b"\xa5" * 12)
        for reg, value in (("r4", n.RADIO_STATE), ("r5", AD_DMA), ("r6", MODE - 14)):
            c.setreg(reg, value)
        c.ends.add(ram(AD_READY))
        c.setreg("ipsr", 56)
        try:
            c.run(ram(AD), count=200000)
            assert c.reg("pc") == ram(AD_READY)
        finally:
            c.setreg("ipsr", 0)
            c.ends.remove(ram(AD_READY))
        assert c.u32(self.RADIO + 0xED0) == AD_DMA and c.u32(self.RADIO) == 1
        return bytes(c.uc.mem_read(AD_DMA, 12))

    def rotations(self):
        c = self.cpu
        c.uc.mem_write(0x23006631, b"\x08")
        c.uc.mem_write(0x2300768E, b"\0")
        c.put32(0x23006634, 1)
        c.put32(0x23006638, 0)
        result = []
        for i in (1, 2, 3, 4, 0):
            c.run(ram(ROTATE))
            assert c.byte(0x2300768E) == i
            result.append(c.u32(self.RADIO + 0x708))
        return result


def _paired_mouse(image, wire, table):
    from superlamzu.platforms.emulation import Arm
    from superlamzu.targets.pong_zero_0400 import MOUSE_RAM_CODE, mouse_layout

    source, runtime, _ = MOUSE_RAM_CODE
    delta = runtime - source
    decode, copied = 0x0E088122, 0x0E08819A
    raw = bytes.fromhex("94f846300b2badd194f84730ad2ba9d1fff7fbfe")
    if image.get(decode, len(raw)) != raw:
        raise ValueError("PONG Mouse native 0xAD preimage changed")
    with Arm(image, layout=mouse_layout()) as c:
        c.uc.mem_map(0x53020000, 0x10000)
        state = 0x2300B0D0
        c.uc.mem_write(state + 0x46, wire)
        for reg, value in (("r4", state), ("r5", 0x5302C000), ("r6", 1), ("r8", 0x2300B0C9)):
            c.setreg(reg, value)
        c.ends.add(copied + delta)
        c.run(decode + delta)
        assert c.reg("pc") == copied + delta
        assert bytes(c.uc.mem_read(state + 0x192, 5)) == table


class JournalReplay(_ChannelReplay):

    def __init__(self, cpu, metadata):
        super().__init__(cpu, metadata)
        self.feature = FeatureReplay(cpu)
        self.request = self.feature.request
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
        self.writes = []

        def record_write(_uc, _access, address, size, _value, _user):
            self.writes.append((address, size, cpu.reg("primask")))

        cpu.add_hook(UC_HOOK_MEM_WRITE, record_write, begin=_PAGE, end=_PAGE + 0xFFF)

    def cold(self):
        a = self.cpu
        a.run(0x0E0BAD28, count=250000)
        run_until(a, nv.BOOT_CALL, nv.BOOT_CALL + 4)
        a.run(0x0E0BCB0A)  # The native post-boot USB queue init preserves the channel pads.
        assert bytes(a.uc.mem_read(0x23004180, 96)) == self.initial[:96]
        assert bytes(a.uc.mem_read(0x23004170, 16)) == self.initial[0x800:0x810]
        self.configure()
        return self.status()

    def status(self, args=None):
        command = p.GET if args is None else p.SET
        raw = self.request(command=command, op=p.CUSTOM5, args=args or b"")
        assert raw[:8] == bytes((0xA1, 0, 0, p.HOP_STATUS_BYTES, p.GROUP, command, 0, p.CUSTOM5)), raw.hex()
        return p.decode_hop_status(raw[6:31])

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
    replay.configure(mode=2)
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
                     (command, setup(p.GET, b"", 2)), channels.ram(0x0E0C3F18))
    reply = p.decode_hop_status(bytes(a.uc.mem_read(report + 6, p.HOP_STATUS_BYTES)))
    _want(reply, _CUSTOM)
    assert reply["active"] == "generating" and not reply["active_mhz"]

    assert a.preempt((command, setup(p.SET, b"\1" + _CUSTOM[::-1], 8)),
                     (channels.ram(channels.GENERATOR), ()), nv.NATIVE_WRITE)
    reply = p.decode_hop_status(bytes(a.uc.mem_read(report + 6, p.HOP_STATUS_BYTES)))
    _want(reply, _CUSTOM[::-1])
    assert reply["active_mhz"] == [p.HOP_BASE_MHZ + value for value in _CUSTOM]
    assert replay.generate()[3] == _CUSTOM[::-1]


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


def _verify_queue_ownership(cpu):
    """Cycle native USB writers through each reserved byte and across wrap."""
    pads = (*n.CHANNEL_PADS, *OTA_PADS)
    assert len(set(pads)) == len(pads)
    source, observed = 0x23017E40, 0x23017E80
    put, peek, pop = map(ram, (0x0E0C3BAC, 0x0E0C3C3C, 0x0E0C3C84))
    for index, address in enumerate(pads):
        cpu.uc.mem_write(address, bytes((0xA0 + index,)))
    cpu.run(0x0E0BCB0A)
    for queue in range(6):
        for slot in range(n.QUEUE_DEPTH + 1):
            data = bytes((queue, slot)) + bytes(range(n.QUEUE_RECORD - 4))
            cpu.uc.mem_write(source, data)
            assert cpu.run(put, queue, source, len(data)) == 1
            assert cpu.run(peek, queue, observed) == 1
            assert cpu.byte(observed) == len(data)
            assert bytes(cpu.uc.mem_read(observed + 2, len(data))) == data
            assert cpu.run(pop, queue) == 1
        assert cpu.byte(n.USB_QUEUE + queue * n.QUEUE_STRIDE + 3) == 1
    assert bytes(cpu.byte(address) for address in pads) == bytes(range(0xA0, 0xA0 + len(pads)))
    cpu.run(n.COLD_CLEAR, count=250000)
    assert not any(cpu.byte(address) for address in pads)
    return len(pads)


def verify(candidate, original, *, metadata, mouse=None):
    """Exercise the public command on the exported, role-specific Builder image."""
    from .receiver_hop_nv import _GUARDS

    if not __debug__:
        raise RuntimeError("PONG channel verification requires Python without -O")
    channels.native_guards(original)
    assert candidate.get(channels.GENERATOR, 8) == channels.hook_bytes(metadata)
    assert original.get(nv.BOOT_CALL, 4) == _GUARDS[nv.BOOT_CALL][:4]
    assert candidate.get(nv.BOOT_CALL, 4) == assemble(f"bl #{metadata['boot']:#x}", nv.BOOT_CALL)
    layout = n.replay_layout()
    rotations, stock_cases = 0, 0
    with Arm(original, layout=layout) as s, Arm(candidate, layout=layout) as c:
        stock, actual = _ChannelReplay(s), JournalReplay(c, metadata)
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
                    _paired_mouse(mouse, wire, selection)
                rotations += 5
            _want(actual.cold(), selection)
        _want(actual.status(b"\0"), b"")
        _want(actual.cold(), b"")
        _recency(actual)
        c.uc.mem_write(nv.SLOT0, b"\xa5" * nv.RECORD_BYTES)
        _want(actual.cold(), b"")
        actual.check_bounds()
        reserved = _verify_queue_ownership(c)
    return dict(result="PASS", public_operation=True, native_seed_cases=stock_cases, native_rotation_writes=rotations,
                stationary_set=True, cold_boot=True, torn_writes=2, interleaves=2, invalid_envelope=True,
                paired_mouse=mouse is not None,
                sequence_wrap=True, intrinsic_validation=True, persistence="save-on-set", queue_padding_bytes=reserved,
                guarded_storage_bytes=nv.RECORD_BYTES)
