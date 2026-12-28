"""Exercise both native type-5 consumers on the exported H20 mouse APP."""
import struct

from superlamzu.updates import ota_protocol as wire


def fragments(report):
    end = 6 + report[3]
    return [bytes((((i // 4 + 1) << 4 | (13 if i + 4 >= end else 5)) & 255,))
            + report[i:i + 4].ljust(4, b'\0') for i in range(0, end, 4)]


def consume(cpu, spec, parts, path):
    """Start after native dequeue/type selection; run through the original BL."""
    src, ram, _ = spec['copy']
    sites = tuple(spec['sites'])
    saved = cpu.uc.context_save()
    try:
        for i, part in enumerate(parts):
            which = path(i) if len(sites) > 1 else 0
            sp = cpu.layout.stack - (which + 1) * 0x1000
            end = ram + spec['calls'][which] - src + 4
            cpu.setreg('sp', sp)
            cpu.uc.mem_write(sp + 8, bytes([len(part)]) + part)
            # A previous full queue run may have cached the native epilogue.
            cpu.uc.ctl_remove_cache(end, end+4)
            cpu.uc.emu_start((ram + sites[which] - src) | 1, end, count=10000)
            assert cpu.reg('pc') == end and cpu.reg('sp') == sp and not cpu.reg('primask')
    finally:
        cpu.uc.context_restore(saved)


def verify(cpu, spec, mailbox, busy, size, advance, *, header, receive=None):
    arm = wire.mouse_request(2, wire.ARM, struct.pack('<BII', 78, size, 0x12345678) + bytes(range(32)))
    parts = fragments(arm)
    assert len(parts) == 13

    def check(batch, expected=None, path=lambda i: i & 1):
        assert not cpu.byte(busy)
        before = cpu.uc.mem_read(mailbox, 64)
        if receive is None:
            consume(cpu, spec, batch, path)
        else:
            for part in batch:
                receive(cpu, part)
        if expected is None:
            assert not cpu.byte(busy) and cpu.uc.mem_read(mailbox, 64) == before
        else:
            n = 6 + expected[3]
            assert cpu.byte(busy) and cpu.uc.mem_read(mailbox, n) == bytes([header]) + expected[1:n]
            cpu.uc.mem_write(busy, b'\0')

    splits = len(parts) + 1 if len(spec['calls']) == 2 else 1
    for cut in range(splits):
        check(parts, arm, lambda i: int(i >= cut))
    for i in range(len(parts)):
        check(parts[:i] + parts[i+1:])
        check(parts, arm)
    check(parts[:6] + [parts[7], parts[6]] + parts[8:])
    check(parts[:7] + parts[6:], arm)
    conflict = parts[6][:-1] + bytes([parts[6][-1] ^ 1])
    check(parts[:7] + [conflict] + parts[7:])
    check(parts[:7] + [parts[7][:-1]] + parts[8:])
    check(parts[:6] + [bytes([parts[6][0] | 8]) + parts[6][1:]])
    check(parts[:6])
    advance(250000)
    check(parts[6:])
    check(parts, arm)
    full = arm[:3] + b'\x3a' + arm[4:51] + bytes(range(13))
    check(fragments(full), full)
    assert not cpu.byte(spec['length'])
    return dict(result='PASS', arm_fragments=len(parts), splits=splits,
                missing=len(parts), duplicate=True, conflicting=True, reordered=True,
                expired=True, full_64=True)
