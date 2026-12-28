"""Replay each installed APP's native search request, reply and connected data."""
import struct
from contextlib import ExitStack

from unicorn import UC_HOOK_MEM_WRITE

from superlamzu.platforms.emulation import Arm, MemoryLayout, THORN_LAYOUT


PAIR_ADDRESS = 0x12345678


def _map_pages(cpu, pages):
    mapped = tuple(cpu.uc.mem_regions())
    for page in pages:
        if not any(lo <= page <= hi for lo, hi, _ in mapped):
            cpu.uc.mem_map(page, 4096)


def _paired_parameters(cpu, radio):
    assert cpu.u32(radio+0x500) == 9 and cpu.u32(radio+0xe20) & 15 == 6
    assert cpu.u32(radio+0xe28) == 0x1040040
    assert [cpu.u32(radio+off) for off in range(0xe2c, 0xe50, 4)] == [
        0xb2b4b6b8, PAIR_ADDRESS, 0x23c343e7, 0x13e363a3, 2, 4, 2, 0x11021, 0xffff]


def init_mouse_radio(cpu, *, thorn, x=None):
    if thorn:
        radio, entry, stored = 0x5302c000, 0x0e0737f0, 0x2300bf14+0x18
        pages = (0x5300e000, 0x5302e000, 0x0fffe000)
    else:
        radio, entry, stored = 0x5008a000, x(0x22710), x(0x2000c39c)+0x1c
        pages = (0x5010e000,)
    _map_pages(cpu, (radio, 0xe000e000, *pages))
    cpu.put32(stored, PAIR_ADDRESS)
    cpu.run(entry, count=100000)
    _paired_parameters(cpu, radio)


def init_receiver_radio(cpu, spec):
    _map_pages(cpu, spec['rf_pages'])
    cpu.put32(spec['paired_address'], PAIR_ADDRESS)
    for key in ('timer_init', 'radio_init', 'dppi_init'):
        cpu.run(spec[key], count=100000)
    _paired_parameters(cpu, spec['radio'])


def _cold(cpu, startup, reset, cutoff):
    assert cpu.image.u32(cpu.image.base + 4) == reset | 1
    context = cpu.uc.context_save()
    cpu.ends.add(cutoff)
    cpu.run(reset)
    assert cpu.reg('pc') == cutoff
    cpu.ends.remove(cutoff)
    cpu.uc.context_restore(context)
    # Exercise the native startup copy with dirty destinations; peripheral
    # initialization and kernel scheduling are external boot boundaries.
    src, dst, size = startup['code_copy']
    source, dest, n = (startup[key] for key in ('source', 'run', 'bytes'))
    for a, count in ((dst, size), (dest, n)):
        cpu.uc.mem_write(a, b'\xa5' * count)
    cpu.run(startup['native_startup'], count=300000)
    assert bytes(cpu.uc.mem_read(dst, size)) == cpu.image.get(src, size)
    assert bytes(cpu.uc.mem_read(dest, n)) == cpu.image.get(source, n)


def _peripherals(cpu, page, radio):
    cpu.uc.mem_map(page, 0xb000)
    cpu.uc.mem_map(0xe000e000, 0x2000)
    cpu.add_hook(UC_HOOK_MEM_WRITE,
                 lambda uc, access, ea, size, value, data: cpu.put32(radio+0x220, int(value == 1)),
                 begin=radio+0x10, end=radio+0x10)


def _irq(cpu, vector, radio, event):
    cpu.put32(radio+event, 1)
    cpu.run(vector, count=150000)
    assert cpu.u32(radio+event) == 0


def _packet(cpu, radio):
    dma = cpu.u32(radio+0xed0)
    length = cpu.byte(dma)
    assert 1 <= length < 64
    return bytes(cpu.uc.mem_read(dma, length+1))


def _usb_report(cpu, target, spec, thorn):
    reports = []

    def endpoint(arm):
        reports.append(bytes(arm.uc.mem_read(arm.reg('r2'), arm.reg('r1'))))
        return 0

    if thorn:
        cpu.run(target.USB_QUEUE_INIT_ALL)
        cpu.run(spec['heap_init'], spec['heap'], spec['heap_start'],
                spec['heap_end']-spec['heap_start'], count=100000)
        cpu.uc.mem_write(0x23007924, b'\1')
        fifo = []
        cpu.stub(target.runtime(target.FIFO_PUT), effect=lambda arm: fifo.append(arm.reg('r1')) or 0)
        cpu.stub(target.runtime(target.USB_SUBMIT), effect=endpoint)
        assert cpu.run(target.runtime(target.RF_STAGING['callback']), 0) == 1
        assert cpu.run(target.runtime(target.RECEIVE_DISPATCH)) == 1
        assert len(fifo) == 1 and cpu.byte(fifo[0]+5) == 2
        # The kernel returns the node queued by the RF consumer. Run the report
        # thread through ring insertion, ring lookup and its endpoint submit.
        cpu.stub(target.runtime(target.FIFO_GET), effect=lambda _: fifo.pop())
        cpu.stub(target.runtime(target.REPORT_WAKE))
        stop = target.runtime(0x0E0C51B8)
        cpu.ends.add(stop)
        cpu.run(target.runtime(target.REPORT_THREAD), count=100000)
        cpu.ends.remove(stop)
        assert cpu.reg('pc') == stop
    else:
        cpu.run(0x16F64, 1)
        cpu.put32(0x20006DE8+0x34, target.PARSER|1)
        cpu.uc.mem_write(0x20009007, b'\1')
        cpu.uc.mem_write(0x20009003, b'\2')
        cpu.uc.mem_write(0x20003574+115, b'\1')
        cpu.uc.mem_write(0x20008310, b'\1')
        cpu.stub(0x19DAC)  # Native IRQ exit returns to the modeled scheduler.
        cpu.stub(0x20003158, effect=endpoint)
        cpu.put32(0x500C9100, 1)
        cpu.setreg('ipsr', 201+16)
        cpu.run(0x19234, count=100000)
        cpu.setreg('ipsr', 0)
    assert len(reports) == 1 and len(reports[0]) == 8
    return reports[0]


def verify(mouse_image, receiver_image, *, thorn):
    if thorn:
        from superlamzu.targets import target as mouse_target
        from superlamzu.builds import receiver as receiver_target
        spec = receiver_target.OTA
        ml, rl = THORN_LAYOUT, receiver_target.emulation_layout()
        mstartup, rstartup = mouse_target.MOUSE_STARTUP_COPY, mouse_target.RECEIVER_DATA_PACK
        ms, rs = mouse_target.RADIO_STATE, spec['link_state']
        mstart, rstart = 0x230029A0, 0x23001274
        mi, ri = 0x0E073E7C, spec['radio_vector']
        request, phase, owner, pending = 8, 0x189, 5, 6
        qinit, qraw = 0x0E073F0C, 0x230039B8
        mouse_slot = 0x0E073EC0
        hops, params, signal = mouse_target.CHAN_HOPS, 0x2300661C, 0x53025000
        ids, address = 0x2300BF14+0x10, 0x2300BF14+0x1c
        rate, clock, rclear = 0x2300D6EC, 0x53022000, 0x0E0BBBC8
        mreset, mcut, rreset, rcut = 0x0E074FA0, 0x0E074FBA, 0x0E0B5960, 0x0E0B597A
        x = None
    else:
        from MAYA_X_V2 import receiver as receiver_target, target as mouse_target
        from MAYA_X_V2.receiver_facts import OTA as spec, DATA_PACK as rstartup
        if mouse_image.u32(mouse_image.base) == 0x20016FB0:
            from MAYA_S_V2 import target as exact
            x = exact.mouse_address
        else:
            exact = mouse_target
            x = lambda value: value
        ml = MemoryLayout(((0x20000000, 0x80000),), exact.SP, 0x2007F000, copies=exact.COPIES)
        rl = receiver_target.LAYOUT
        mstartup = dict(code_copy=exact.COPIES[1], source=exact.RAM_DATA_SRC,
                        run=exact.RAM_DATA_RUN, bytes=exact.RAM_DATA_LEN, native_startup=0x2335C)
        ms, rs = x(0x2000E8C5), spec['link_state']
        mstart, rstart = x(0x200050DC), 0x20001EC0
        mi, ri = x(0x20005090), spec['radio_vector']
        request, phase, owner, pending = 5, 0x186, 2, 3
        qinit, qraw = x(0x22E38), x(0x20005A78)
        mouse_slot = x(0x20005a60)
        hops, params, signal = x(0x2000EA56), 0x20006DE8, 0x500C9000
        ids, address = x(0x2000C39C)+0x12, x(0x2000C39C)+0x20
        rate, clock, rclear = x(0x2000EA51), 0x50082000, 0x19CA8
        mreset, mcut, rreset, rcut = 0x23850, 0x2386a, 0x1a1bc, 0x1a1d6
    radio = spec['radio']
    with ExitStack() as stack:
        m = stack.enter_context(Arm(mouse_image, layout=ml))
        r = stack.enter_context(Arm(receiver_image, layout=rl))
        for cpu in (m, r):
            _peripherals(cpu, clock, radio)
            if not thorn:
                cpu.uc.mem_map(signal, 0x1000)
        _cold(m, mstartup, mreset, mcut)
        _cold(r, rstartup, rreset, rcut)
        r.uc.mem_write(spec['flag'], b'\1')
        r.run(rclear, count=150000)
        assert r.byte(spec['flag']) == 0
        init_receiver_radio(r, spec)
        init_mouse_radio(m, thorn=thorn, x=x)
        r.run(receiver_target.QUEUE_INIT_ALL)
        for index in range(3):
            m.run(qinit, index)

        # The maintained device reloads the matching bond and configured rate.
        r.put32(rs, 1)
        r.uc.mem_write(rs+pending, b'\1')
        r.uc.mem_write(rs+request, b'\1')
        r.uc.mem_write(params+2, struct.pack('<H', 0x0101))
        r.uc.mem_write(params+10, struct.pack('<HH', 0x1234, 0xabcd))
        m.uc.mem_write(ids, struct.pack('<HH', 0x1234, 0xabcd))
        m.put32(address, PAIR_ADDRESS)
        m.uc.mem_write(rate, b'\x08')
        m.uc.mem_write(ms, b'\1\0\0\1\0\1')
        r.run(rstart, count=100000)
        m.run(mstart, count=100000)
        assert (m.byte(ms+0x186), r.byte(rs+phase)) == (1, 1)
        request_frame = _packet(m, radio)
        assert request_frame[:2] == b'\x0a\xda'
        assert m.u32(radio+0x708) == r.u32(radio+0x708)
        r.uc.mem_write(r.u32(radio+0xed0), request_frame)
        for cpu in (m, r):
            cpu.put32(radio+0xe0c, 1)
            cpu.put32(radio+0xe10, 0)
        _irq(m, mi, radio, 0x21c)
        _irq(r, ri, radio, 0x218)
        assert (m.byte(ms+0x186), r.byte(rs+phase)) == (3, 3)
        ad = _packet(r, radio)
        assert ad[:2] == b'\x0b\xad'
        m.uc.mem_write(m.u32(radio+0xed0), ad)
        _irq(m, mi, radio, 0x21c)
        _irq(r, ri, radio, 0x218)
        assert (m.byte(ms+0x186), r.byte(rs+phase)) == (8, 8)
        table = bytes(m.uc.mem_read(hops, 5))
        assert table == ad[3:8] and len(set(table)) == 5
        assert m.byte(ms+2) == r.byte(rs+owner) == 1
        assert m.u32(radio+0x708) == r.u32(radio+0x708) == table[0]
        assert m.u32(radio+0xe40) == r.u32(radio+0xe40) == 1 << m.u32(radio+0xe3c)

        # A normal queue2 motion record is assembled on the installed mouse.
        # Run the slot timer to open the first connected RX window and use the
        # receiver's own CRC/sequence path to stage it for the report parser.
        delta = struct.pack('<hh', 11, -3)
        scratch = ml.stack - 512
        m.uc.mem_write(scratch, delta)
        assert m.run(qraw, 2, scratch, len(delta)) == 1
        transcript = []
        for _ in range(6):
            m.put32(spec['timer']+0x158, 1)
            m.run(mouse_slot, count=120000)
            raw = _packet(m, radio)
            transcript.append(raw.hex())
            r.put32(spec['timer']+0x14c, 1)
            r.run(spec['slot_vector'], count=120000)
            assert r.byte(rs+phase) == 6
            r.uc.mem_write(r.u32(radio+0xed0), raw)
            r.put32(radio+0xe10, m.u32(radio+0xe3c))
            _irq(r, ri, radio, 0x218)
            _irq(m, mi, radio, 0x21c)
            reply = _packet(r, radio)
            m.uc.mem_write(m.u32(radio+0xed0), reply)
            m.put32(radio+0xe10, r.u32(radio+0xe3c))
            _irq(m, mi, radio, 0x21c)
            _irq(r, ri, radio, 0x218)
            if len(raw) == 8 and raw[2] & 15 == 2 and raw[4:] == delta:
                break
        else:
            raise AssertionError(('post-reset normal traffic', transcript))
        staging = receiver_target.RF_STAGING['stage']
        assert bytes(r.uc.mem_read(staging, len(raw)-1)) == bytes((raw[0]-1,)) + raw[2:]
        assert r.u32(signal) == 1
        assert r.run(spec['link']) == 8 and m.byte(ms+1) == 1
        usb = _usb_report(r, receiver_target, spec, thorn)
        assert usb[2:6] == delta
        return dict(native_reset_entries=True, native_startup_copies=True, receiver_ota_cleared=True,
                    search_request=request_frame.hex(), search_reply=ad.hex(), channels=list(table),
                    connected_packet=raw.hex(), received_delta=[11, -3], normal_rf_staging=True,
                    normal_ack=reply.hex(), data_slots=len(transcript), usb_report=usb.hex())
