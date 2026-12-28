"""Exercise the receiver USB dispatcher, native heap, vector shims and RF DMA."""
import struct
from dataclasses import replace

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

from superlamzu.updates import ota_protocol as wire
from superlamzu.platforms.emulation import Arm
from superlamzu.updates.ota_rejoin_checks import init_receiver_radio
from superlamzu.updates.receiver_ota_bulk import CONTEXT_BYTES, IDLE_US, SLOT_US


class ReceiverEndpoint:
    """Execute a built receiver. Only radio tasks, the clock and reset are peripherals."""

    def __init__(self, image, builder, *, thorn):
        if thorn:
            from superlamzu.builds import receiver as target
            spec, layout = target.OTA, target.emulation_layout(builder)
            usb_entry = 0x0E0B2E12
        else:
            from MAYA_X_V2 import receiver as target
            from MAYA_X_V2.receiver_facts import OTA
            spec, layout = OTA, target.LAYOUT
            usb_entry = 0x1787A
        self.initialize(image, layout, spec, usb_entry)

    def initialize(self, image, layout, spec, usb_entry, *, cold_clear=None):
        self.usb_entry = usb_entry
        self.cpu = cpu = Arm(image, layout=layout)
        self.spec = spec
        self.end = spec['local_done']
        self.radio, self.timer, self.grtc = spec['radio'], spec['timer'], spec['grtc']
        self.reset_requested = False
        self.mode = 'disabled'
        self.now = 0
        self.running = False
        self.timer_irqs = 0
        self.last_slot = 0
        # The bulk stream enters the VM tens of thousands of times. Keep
        # Unicorn hooks restricted to actual peripherals and stop locations.
        for hook in cpu._hooks:
            cpu.uc.hook_del(hook)
        cpu._hooks.clear()
        cpu.add_hook(UC_HOOK_CODE, lambda uc, *_: uc.emu_stop(), begin=self.end, end=self.end)
        for page in (self.radio, self.timer, self.grtc & ~4095, 0xE000E000):
            cpu.uc.mem_map(page, 4096)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._radio_task, begin=self.radio, end=self.radio+0x10)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._timer_write, begin=self.timer, end=self.timer+0x308)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._reset, begin=0xE000ED0C, end=0xE000ED0C)
        cpu.ends.add(self.end)
        if cold_clear is not None:
            cpu.run(cold_clear, count=250000)
        cpu.run(spec['heap_init'], spec['heap'], spec['heap_start'],
                spec['heap_end']-spec['heap_start'], count=100000)
        init_receiver_radio(cpu, spec)
        assert cpu.u32(self.timer+0x510) == 5 and cpu.u32(self.timer+0x200) == 8
        assert self.timer_irqs == 0xe0000 and not self.running
        assert cpu.u32(self.timer+0x8c) == cpu.u32(self.radio+0x30c) == 0x80000002
        self.set_connected(True)
        self._vectors = {}
        for index, key in enumerate(('radio', 'slot')):
            address = spec['vector_base'] + 4*(16+spec[key+'_irq'])
            value = int.from_bytes(image.get(address, 4), 'little')
            vector = value & ~1
            assert value & 1
            if 'irq_vector_sites' in spec:
                assert address == spec['irq_vector_sites'][index] and vector in image.mem
            else:
                assert vector == spec[key+'_vector']
            self._vectors[key] = vector

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.cpu.close()

    def set_connected(self, connected):
        state = self.spec['link_state']
        self.cpu.put32(state, int(connected))
        self.cpu.uc.mem_write(state+self.spec['link_offset'], bytes((int(connected),)))

    def context_pointer(self):
        spec = self.spec
        stride = spec['pointer_stride']
        width = spec.get('pointer_bytes', 4 if stride == 1 else 3)
        stored = bytes(self.cpu.byte(spec['pointer']+i*stride) for i in range(width))
        bank = (spec['heap_start'] >> (8*width)) << (8*width)
        return bank | int.from_bytes(stored, 'little')

    def _timer_write(self, uc, access, address, size, value, user):
        offset = address-self.timer
        if offset == 0 and value == 1:
            self.running = True
        elif offset == 4 and value == 1:
            self.running = False
        elif offset == 0xC and value == 1:
            self.last_slot = self.now
        elif offset == 0x304:
            self.timer_irqs |= value
        elif offset == 0x308:
            self.timer_irqs &= ~value

    @property
    def slot_us(self):
        assert self.cpu.u32(self.timer+0x510) == 5
        return self.cpu.u32(self.timer+0x54c)

    def _radio_task(self, uc, access, address, size, value, user):
        if value != 1:
            return
        if address == self.radio:
            self.mode = 'tx'
            self.cpu.put32(self.radio+0x520, 11)
        elif address == self.radio+4:
            self.mode = 'rx'
            self.cpu.put32(self.radio+0x520, 3)
        elif address == self.radio+0x10:
            self.mode = 'disabled'
            self.cpu.put32(self.radio+0x520, 0)
            self.cpu.put32(self.radio+0x220, 1)

    def _reset(self, uc, access, address, size, value, user):
        assert value & 0xffff0004 == 0x05fa0004
        self.reset_requested = True
        self.cpu.ends.add(self.cpu.reg('pc'))
        uc.emu_stop()

    def command(self, report):
        assert len(report) == 64 and not self.reset_requested
        self.cpu.uc.mem_write(self.spec['report'], bytes(report))
        self.cpu.setreg('r4', self.spec['report'])
        self.cpu.run(self.usb_entry, count=100000)
        return bytes(self.cpu.uc.mem_read(self.spec['report'], 64))

    def packet(self):
        assert self.mode == 'tx'
        address = self.cpu.u32(self.radio+0xed0)
        assert self.spec['heap_start'] <= address <= self.spec['heap_end']-64
        size = self.cpu.byte(address)
        assert 2 <= size <= 53
        return bytes(self.cpu.uc.mem_read(address, 1+size))

    def _disabled_event(self, *, service=True):
        self.mode = 'disabled'
        self.cpu.put32(self.radio+0x520, 0)
        self.cpu.put32(self.radio+0x21c, 1)
        self.cpu.put32(self.radio+0x220, 1)
        if service:
            self.cpu.run(self._vectors['radio'])

    def tx_complete(self):
        assert self.mode == 'tx'
        self._disabled_event()
        assert self.mode == 'rx'

    def _ack_dma(self, raw, crc, match):
        assert len(raw) <= 54
        address = self.cpu.u32(self.radio+0xed0)
        assert self.spec['heap_start'] <= address <= self.spec['heap_end']-64
        self.cpu.uc.mem_write(address, bytes(raw))
        self.cpu.put32(self.radio+0xe0c, int(crc))
        self.cpu.put32(self.radio+0xe10, self.cpu.u32(self.radio+0xe3c) if match is None else match)

    def ack(self, raw, *, crc=True, match=None, defer_irq=False):
        assert self.mode == 'rx'
        self._ack_dma(raw, crc, match)
        self._disabled_event(service=not defer_irq)

    def advance(self, us):
        end = self.now + us
        assert self.running and self.timer_irqs == 1 << 19
        assert self.cpu.u32(self.timer+0x200) == 8 and self.slot_us > 0
        # Compare events latch. Coalesce elapsed periods at the last actual
        # interrupt boundary when the simulation advances across a long wait.
        ticks = (end-self.last_slot) // self.slot_us
        if ticks:
            self.last_slot += ticks * self.slot_us
            self.cpu.put32(self.grtc, self.last_slot)
            self.cpu.put32(self.timer+0x14c, 1)
            self.cpu.run(self._vectors['slot'])
            assert self.reset_requested or not self.cpu.u32(self.timer+0x14c)
            if not self.reset_requested and self.cpu.u32(self.radio+0x220):
                self.cpu.run(self._vectors['radio'])
        self.now = end
        self.cpu.put32(self.grtc, end)


def verify(builder, *, thorn):
    from superlamzu.builds.verify import patched_image
    image = patched_image(builder)
    return verify_transport(lambda: ReceiverEndpoint(image, builder, thorn=thorn))


def verify_transport(open_link):
    with open_link() as link:
        def cmd(op, body=b''):
            raw = link.command(wire.receiver_request(op, body))
            assert raw[0] == 0xa1 and raw[3] == wire.RX_REPLY_BYTES
            return wire.receiver_reply(raw[6:6+raw[3]], op)

        assert not cmd(wire.STATUS).on
        assert not cmd(wire.EXIT).on and not link.reset_requested
        assert cmd(wire.PUT, bytes((wire.BK_PING,))).result == 2
        malformed = bytearray(wire.receiver_request(wire.START, b'N'))
        malformed[7] = 81
        assert wire.receiver_reply(link.command(malformed)[6:27], wire.START).result == 3
        link.set_connected(False)
        assert not cmd(wire.START, b'N').on
        link.set_connected(True)
        link.cpu.put32(link.radio+0xe40, 1)
        assert not cmd(wire.START, b'N').on
        link.cpu.put32(link.radio+0xe40, 5)
        assert cmd(wire.START, b'N').on
        assert link.cpu.u32(link.radio+0xe40) == 4
        assert link.cpu.u32(link.radio+0x30c) == link.cpu.u32(link.timer+0x8c) == 0
        assert (link.slot_us, link.running, link.timer_irqs) == (SLOT_US, True, 1 << 19)
        assert cmd(wire.START, b'N').accepted == 0
        assert cmd(wire.START, b'M').result == 3
        heap = link.spec['heap']
        root = link.context_pointer()
        assert link.cpu.byte(link.spec['flag']) == 1 and link.cpu.u32(root-4) == heap
        assert link.spec['heap_start'] <= root <= link.spec['heap_end']-CONTEXT_BYTES
        assert all(link.cpu.u32(link.radio+off) == 0 for off in (0x100, 0x104, 0x108, 0x10c))
        assert link.cpu.u32(link.radio+0x708) == 78
        assert link.cpu.u32(link.radio+0x400) == 0x80001
        for i in range(wire.DEPTH):
            ack = cmd(wire.PUT, bytes((wire.BK_PING,)))
            assert ack.free == wire.DEPTH-1-i and ack.acked == 0
        assert cmd(wire.PUT, bytes((wire.BK_PING,))).result == 1
        first = link.packet()
        assert first == bytes((2, wire.BK_PING, 0))
        link.tx_complete()
        ack0 = bytes((8, wire.BK_ACK, 0, 0, 1))+struct.pack('<I', 0x12345678)
        for raw, crc, match in ((ack0, False, 2), (ack0, True, 1),
                                (bytes((8, wire.BK_ACK, 1, 0, 1, 0, 0, 0, 0)), True, 2)):
            link.ack(raw, crc=crc, match=match)
            assert link.mode == 'rx' and cmd(wire.STATUS).acked == 0
        link.advance(wire.TIMEOUT_US)
        assert link.mode == 'rx'
        link.advance(1)
        assert link.mode == 'rx'
        link.advance(SLOT_US-1)
        assert link.packet() == first and cmd(wire.STATUS).resent == 1
        link.tx_complete()
        link.ack(ack0)
        state = cmd(wire.STATUS)
        assert state.acked == 1 and state.state == 1 and state.info == 0x12345678
        for i in range(1, 260):
            if i >= wire.DEPTH:
                assert cmd(wire.PUT, bytes((wire.BK_PING,))).result == 0
            assert link.packet() == bytes((2, wire.BK_PING, i & 255))
            link.tx_complete()
            link.ack(bytes((8, wire.BK_ACK, i & 255, 0, 1, 0, 0, 0, 0)))
        state = cmd(wire.STATUS)
        assert (state.acked, state.free, state.seq) == (260, wire.DEPTH, 3)
        link.advance(IDLE_US)
        assert link.reset_requested
    with open_link() as link:
        idle = cmd(wire.STATUS)
        assert idle.info == 0 and not idle.on and not link.running
        assert cmd(wire.CAPABILITIES) == replace(idle, info=wire.RX_CAPS)

        def data(ordinal):
            return (bytes((wire.BK_DATA,)) + ((ordinal-1)*wire.CHUNK).to_bytes(3, 'little')
                    + bytes((ordinal & 255,)) * wire.CHUNK)

        def indexed(ordinal, frame):
            return struct.pack('<I', ordinal) + frame

        def put(ordinal, frame):
            return cmd(wire.PUT_INDEXED, indexed(ordinal, frame))

        begin = bytes((wire.BK_BEGIN,)) + struct.pack('<II', 512000, 0x12345678)
        assert put(0, begin).result == 2
        assert cmd(wire.START, b'N').on
        assert put(0xffffffff, begin).result == 4
        for malformed in (bytes((wire.BK_INSTALL,))+b'\0'*4, bytes((wire.BK_PING,)), begin[:-1]):
            body = bytes((wire.PUT_INDEXED,)) + indexed(0, malformed)
            raw = wire.packet(len(body), wire.RX_COMMAND, body, cls=wire.RX_GROUP)
            assert wire.receiver_reply(link.command(raw)[6:27], wire.PUT_INDEXED).result == 3
        frames = (begin, *(data(i) for i in range(1, wire.DEPTH)))
        for i, frame in enumerate(frames):
            state = put(i, frame)
            assert (state.result, state.free, state.acked, state.accepted) == (
                0, wire.DEPTH-i-1, 0, i+1)
        assert put(wire.DEPTH-1, frames[-1]) == state
        assert put(wire.DEPTH, data(wire.DEPTH)).result == 1
        assert put(wire.DEPTH-2, frames[-2]).result == 4
        assert put(wire.DEPTH+1, data(wire.DEPTH+1)).result == 4
        assert put(wire.DEPTH-1, frames[-1][:-1]+b'\xff').result == 4
        assert put(wire.DEPTH-1, begin).result == 4
        assert cmd(wire.CAPABILITIES) == cmd(wire.STATUS) == state
        for i in range(260):
            if i >= wire.DEPTH:
                frame = data(i)
                assert put(i+(1 << 16), frame).result == 4
                assert put(i+(1 << 24), frame).result == 4
                assert put(i, frame).accepted == i+1
            else:
                frame = frames[i]
            assert link.packet() == bytes((len(frame)+1, frame[0], i & 255)) + frame[1:]
            link.tx_complete()
            prefix = bytes((8, wire.BK_ACK, i & 255, 0, 1))
            if i == 257:
                link.ack(prefix + bytes(4))  # DATA #1, same sequence, old offset.
                assert link.mode == 'rx' and cmd(wire.STATUS).acked == i
            link.ack(prefix + (frame[1:4] if i else bytes(3)) + b'\0')
            if i >= wire.DEPTH-1:
                state = put(i, frame)
                assert (state.result, state.free, state.acked, state.seq, state.accepted) == (
                    0, wire.DEPTH, i+1, i & 255, i+1)
        assert not put(260, data(260)).result and not put(261, data(261)).result
        link.tx_complete()
        link.ack(bytes((8, wire.BK_ACK, 4, 3, 1)) + data(260)[1:4] + b'\0')
        link.advance(wire.TIMEOUT_US + SLOT_US)
        rejected = cmd(wire.STATUS)
        assert (link.mode, rejected.acked, rejected.status, rejected.info) == ('disabled', 261, 3, 259*wire.CHUNK)
    with open_link() as link:
        # A busy native heap must decline START with the ordinary radio intact.
        size = link.spec['heap_end'] - link.spec['heap_start']
        assert link.cpu.run(link.spec['allocate'], size-512)
        reply = link.command(wire.receiver_request(wire.START, b'N'))
        assert wire.receiver_reply(reply[6:27], wire.START).result == 3
        assert link.cpu.byte(link.spec['flag']) == 0 and not link.running
        assert link.cpu.u32(link.radio+0x30c) == 0x80000002
    with open_link() as link:
        cpu, spec = link.cpu, link.spec
        pair = cpu.u32(spec['paired_address'])
        allocated, freed = [], []

        def changed(uc, pc, size, data):
            if cpu.reg('r0') != CONTEXT_BYTES:
                return
            allocated.append(cpu.reg('r0'))
            assert not cpu.reg('primask')
            if event == 'link':
                link.set_connected(False)
            elif event == 'pipe':
                cpu.put32(link.radio+0xe40, 1)
            else:
                cpu.put32(spec['paired_address'], pair ^ 1)

        def release(uc, pc, size, data):
            assert not cpu.reg('primask') and cpu.u32(cpu.reg('r0')-4) == spec['heap']
            freed.append(cpu.reg('r0'))

        cpu.add_hook(UC_HOOK_CODE, release, begin=spec['release'], end=spec['release'])
        hook = cpu.uc.hook_add(UC_HOOK_CODE, changed, begin=spec['allocate'], end=spec['allocate'])
        try:
            # The number of failed starts exceeds the entire native heap.
            for attempt, event in enumerate(('link', 'pipe', 'pair') * 2, 1):
                refused = cmd(wire.START, b'N')
                assert refused.result == 2 and not refused.on and not link.reset_requested
                assert not cpu.byte(spec['flag']) and not link.running
                assert cpu.u32(link.radio+0x30c) == 0x80000002 and not cpu.reg('primask')
                assert len(allocated) == len(freed) == attempt
                link.set_connected(True)
                cpu.put32(link.radio+0xe40, 4)
                cpu.put32(spec['paired_address'], pair)
        finally:
            cpu.uc.hook_del(hook)
        assert len(allocated) == len(freed) == 6
        assert cmd(wire.START, b'N').on
    with open_link() as link:
        # A valid pending ACK wins over the timer even across the GRTC wrap.
        link.now = 0xffffff00
        link.cpu.put32(link.grtc, link.now)
        link.command(wire.receiver_request(wire.START, b'N'))
        link.command(wire.receiver_request(wire.PUT, bytes((wire.BK_PING,))))
        link.tx_complete()
        link.ack(ack0, defer_irq=True)
        link.advance(wire.TIMEOUT_US+SLOT_US)
        reply = link.command(wire.receiver_request(wire.STATUS))
        state = wire.receiver_reply(reply[6:27], wire.STATUS)
        assert (state.acked, state.resent, state.free) == (1, 0, wire.DEPTH)
    for access_kind, offset in ((UC_HOOK_MEM_READ, 0x520), (UC_HOOK_MEM_WRITE, 0x10)):
        with open_link() as link:
            # A valid ACK can complete at STATE read or just as timeout disables RX.
            link.command(wire.receiver_request(wire.START, b'N'))
            link.command(wire.receiver_request(wire.PUT, bytes((wire.BK_PING,))))
            link.tx_complete()
            boundary = link.radio+offset

            def complete_rx(uc, access, address, size, value, user):
                link._ack_dma(ack0, True, None)
                link._disabled_event(service=False)

            link.cpu.add_hook(access_kind, complete_rx, begin=boundary, end=boundary)
            link.advance(wire.TIMEOUT_US+SLOT_US)
            reply = link.command(wire.receiver_request(wire.STATUS))
            state = wire.receiver_reply(reply[6:27], wire.STATUS)
            assert (state.acked, state.resent, state.free, link.mode) == (1, 0, wire.DEPTH, 'disabled')
    return dict(result='PASS', queue_records=wire.DEPTH, sequence_wrap=260,
                retry_us=wire.TIMEOUT_US, idle_reset_us=IDLE_US,
                slot_us=SLOT_US, native_timer_init=True, native_radio_init=True,
                heap_bytes=CONTEXT_BYTES, actual_heap_allocator=True,
                heap_exhaustion_declined=True, start_revalidation_releases=len(freed),
                pending_ack_at_clock_wrap=True,
                ack_arriving_during_timeout=True, actual_radio_and_timer_vectors=True,
                indexed_put=True, indexed_sequence_wrap=260, stale_offset_rejected=True,
                first_rejection_preserved=True)
