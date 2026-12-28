"""Native mapped button producers, link edges, queue0 and final radio frames."""
from contextlib import contextmanager

from superlamzu.builds.common import assemble
from superlamzu.platforms.emulation import Arm
from superlamzu.builds.verify import patched_image


def _atomics(cpu, regions):
    # Unicorn lacks these v8-M operations: use same-width, single-core
    # load/exclusive equivalents in the fixture only, as for receiver delivery.
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for start, end in regions:
        for ins in cs.disasm(bytes(cpu.uc.mem_read(start, end-start)), start):
            op = {'lda.w': 'ldr.w', 'ldaex': 'ldrex', 'stlex': 'strex'}.get(ins.mnemonic)
            if op:
                repl = assemble(op+' '+ins.op_str, ins.address)
                assert len(repl) == ins.size
                cpu.uc.mem_write(ins.address, repl)


class _Fixture:
    def __init__(self, builder, image, layout):
        self.t, self.cpu = builder.target, Arm(image, layout=layout)
        self.f, self.q = self.t.BUTTON_RESYNC, self.t.MOTION_PRIORITY_FIXTURE
        self.thorn = self.q['kind'] == 'thorn'
        self.state = builder.button_resync['state']
        a = self.cpu
        for q in range(3):
            a.run(self.q['qinit'], q)
        a.uc.mem_write(self.f['transport'], b'\1')
        a.uc.mem_write(self.t.RADIO_STATE, b'\1\0')
        if self.thorn:
            a.uc.mem_map(self.f['up_io'], 0x1000)
            _atomics(a, [(0x0E06AEA2,0x0E06AEAC), (0x0E06AF5C,0x0E06AF66),
                         (0x0E07F4F2,0x0E07F4F6)])
            a.stub(0x0E07CB30)       # Native button-thread message post.
            a.stub(0x0E06CA2C)       # Native activity/wake notification.
        else:
            x = self.t.mouse_address
            _atomics(a, [(x(lo),x(hi)) for lo,hi in
                         ((0x1B200,0x1B20A),(0x1A3F4,0x1A3FE),(0x30386,0x3038A))])
            a.stub(x(0x3493E))       # Native button-thread message post.

    def link(self, up):
        a, f = self.cpu, self.f
        site = f['up' if up else 'down']
        size = 8 if up and not self.thorn else 10
        a.setreg('r4', self.t.RADIO_STATE)
        a.setreg('r5', 1)
        if self.thorn:
            a.setreg('r3', 24)
            a.setreg('r1', 0)
        else:
            a.setreg('r2', self.t.RADIO_STATE)
            a.setreg('r1', 1)
            a.setreg('r3', 0)
        a.ends.add(site+size)
        a.run(site)
        a.ends.remove(site+size)
        assert a.byte(self.t.RADIO_STATE+1) == up and a.byte(self.state) == 1
        if self.thorn and up:
            assert a.u32(f['up_io']+0x710) == 24

    def key(self, bit, pressed):
        a = self.cpu
        descriptor = self.q['packet'] + 0x20
        a.uc.mem_write(descriptor, bytes([bit])+bytes(4))
        was = a.byte(self.f['physical'])
        if self.thorn:
            a.run(0x0E06AE7C, 1, int(pressed), descriptor)
        elif pressed:
            a.run(self.t.mouse_address(0x1B1D8), 1, 1, descriptor)
        else:
            x = self.t.mouse_address
            a.uc.mem_write(a.layout.stack + 16, bytes([bit]))
            a.uc.mem_write(a.layout.stack + 12, b'\0')
            a.ends.add(x(0x1A3D4))
            a.run(x(0x1A380))
            a.ends.remove(x(0x1A3D4))
        expected = (was | 1 << (bit-1)) if pressed else (was & ~(1 << (bit-1)))
        assert a.byte(self.f['physical']) == expected

    def send(self, mask):
        a, packet = self.cpu, self.q['packet']
        a.uc.mem_write(packet, bytes([0,0,mask])+bytes(5))
        return a.run(self.q['send'], 7, packet)

    def frame(self):
        a, frame = self.cpu, self.q['frame']
        args = (frame,) if self.thorn else (frame, 1)
        result = a.run(self.t.FRAME_NATIVE, *args)
        if not result:
            return None
        assert result == 1 and a.byte(frame+2) == 2
        return a.byte(frame+3) & 31


def verify(builder, layout):
    image = patched_image(builder)
    features = []

    @contextmanager
    def case(name):
        fixture = _Fixture(builder, image, layout)
        try:
            yield fixture
            features.append(name)
        finally:
            fixture.cpu.close()

    with case('release while disconnected; no motion or second click') as f:
        f.link(True)
        assert f.frame() == 0
        f.key(1, True)
        assert f.frame() == 1
        f.link(False)
        f.key(1, False)
        assert f.send(0) == 7
        f.link(True)
        assert [f.frame(), f.frame()] == [0, None]

    with case('held drag, held-at-connect and mapped chord release') as f:
        f.key(1, True)
        f.link(True)
        assert f.frame() == 1
        f.key(2, True)
        assert f.frame() == 3
        f.link(False)
        f.key(2, False)
        f.key(3, True)
        f.key(4, True)
        f.key(4, False)
        f.link(True)
        assert [f.frame(), f.frame()] == [5, None]
        f.link(False)
        f.link(True)
        assert [f.frame(), f.frame()] == [5, None]

    with case('equal cache; actual append; held macro across physical release; PRIMASK and BASEPRI') as f:
        a = f.cpu
        a.put32(f.f['synthetic'], 8)
        f.key(1, True)
        a.uc.mem_write(f.q['last'], b'\x09')
        for mask in (0, 1):
            f.link(True)
            a.setreg('primask', mask)
            a.setreg('basepri', 0x40)
            old = a.byte(f.q['qbase']+2)
            assert f.frame() == 9 and a.byte(f.q['qbase']+2) != old
            assert a.reg('primask') == mask and a.reg('basepri') == 0x40
            assert f.frame() is None
            f.key(1, False)
            assert [f.frame(), f.frame()] == [8, None]
            f.key(4, True)
            f.key(4, False)
            assert f.frame() is None
            f.key(1, True)
            assert [f.frame(), f.frame()] == [9, None]
            assert a.reg('primask') == mask and a.reg('basepri') == 0x40
            a.setreg('primask', 0)
            f.link(False)

    with case('full queue, no replacement; retain every ordered edge; final correction') as f:
        a, q = f.cpu, f.q
        f.link(True)
        assert f.frame() == 0
        cap = a.byte(q['qbase']+4)
        backlog = [1 + i % 2 for i in range(cap)]
        for val in backlog:
            a.put32(f.f['physical'], val)
            assert f.send(val) == 1
        assert a.byte(q['qbase']) == 1
        before = bytes(a.uc.mem_read(q['qbase'], q['stride']))
        a.put32(f.f['physical'], 4)
        assert f.send(4) == 6
        assert bytes(a.uc.mem_read(q['qbase'], q['stride'])) == before
        assert [f.frame() for _ in range(cap+2)] == backlog + [4, None]
        a.put32(f.f['physical'], 0)
        assert f.send(0) == 1 and f.frame() == 0

    with case('pending native fast press is emitted before correcting release') as f:
        f.link(True)
        f.cpu.uc.mem_write(f.f['fast'], b'\1')
        assert [f.frame(), f.frame(), f.frame()] == [1, 0, None]

    with case('older producer resumed after a new snapshot; wired is untouched') as f:
        f.link(True)
        assert f.frame() == 0
        assert f.send(1) == 1
        assert [f.frame(), f.frame(), f.frame()] == [1, 0, None]
        f.link(False)
        f.link(True)
        f.cpu.uc.mem_write(f.f['transport'], b'\0')
        assert f.frame() is None
        f.cpu.uc.mem_write(f.f['transport'], b'\1')
        assert [f.frame(), f.frame()] == [0, None]

    with case('inactive and down status cannot consume the outstanding correction') as f:
        a, submit = f.cpu, builder.button_resync['submit']
        f.link(True)
        a.uc.mem_write(f.t.RADIO_STATE, b'\0')
        for mode in (0, 1):
            assert a.run(submit, mode, f.q['packet']) == 3
        assert f.frame() is None and a.byte(f.state) == 1
        a.uc.mem_write(f.t.RADIO_STATE, b'\1\0')
        for mode in (0, 1):
            assert a.run(submit, mode, f.q['packet']) == 7
        assert f.frame() is None and a.byte(f.state) == 1
        f.link(True)
        assert [f.frame(), f.frame()] == [0, None]

    with case('producer arriving just after empty observation remains queued') as f:
        a, packet, frame = f.cpu, f.q['packet'], f.q['frame']
        f.link(True)
        assert f.frame() == 0
        a.put32(f.f['physical'], 2)
        a.uc.mem_write(packet, bytes((0,0,2,0,0,0,0,0)))
        args = (frame,) if f.thorn else (frame,1)
        assert a.preempt((f.t.FRAME_NATIVE, args), (f.q['send'], (7,packet)), f.f['frame_empty'])
        assert a.reg('r0') == 0
        assert [f.frame(), f.frame()] == [2, None]

    if builder.target.MOTION_PRIORITY_FIXTURE['kind'] == 'thorn':
        with case('late native frame mirror cannot undo release or bypass queued edges') as f:
            a, packet = f.cpu, f.q['packet']
            f.link(True)
            f.key(1, True)
            assert f.frame() == 1
            assert f.frame() is None  # The actual post-up append was the snapshot.
            f.link(False)
            f.key(1, False)
            f.link(True)
            assert f.frame() == 0
            for mask in (0, 1):
                a.setreg('primask', mask)
                a.setreg('basepri', 0x40)
                a.run(0x0E0879E8, 1)  # Stale caller after its earlier msg7 returned.
                assert a.reg('primask') == mask and a.reg('basepri') == 0x40
            a.setreg('primask', 0)
            a.uc.mem_write(packet, bytes.fromhex('0000000001000000'))
            assert a.run(f.q['send'], 9, packet) == 1 and f.frame() == 0
            f.key(2, True)
            f.key(3, True)
            a.run(0x0E0879E8, 6)
            assert a.byte(f.f['published']) == 0
            assert [f.frame(), f.frame(), f.frame()] == [2, 6, None]

    for site, original in builder.target.CLICK_PREIMAGES.items():
        assert image.get(builder.target.flash_source(site),len(original)) == original
    return dict(result='PASS', cases=len(features), scenarios=features,
                peripheral_scope='mouse FIFO/actual radio frame; no RF or USB hardware')
