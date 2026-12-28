"""Replay PONG Mouse .11 RADIO IRQ and native configuration reassembly."""

from superlamzu.radio.pong_live_delta import _QueueReplay as RF
from superlamzu.targets import pong_zero as T


RADIO, TIMER = 0x5302C000, 0x53028000
RX_IRQ = T.mouse_runtime(0x0E089B1C)
RX_PIPE, TX_PID, REVERSE_PID = 0x2300CE59, 0x2300CE56, 0x2300CE55
RX_RING, RX_CONSUME = 0x2300CCE5, T.mouse_runtime(0x0E088C4C)
PICKER = T.mouse_runtime(0x0E088EF0)
RATE_SELECT, RATE_SELECTION = 0x0E071FE4, 0x2300CFEC
TIMER_RESTORE = T.mouse_runtime(0x0E0892AC)


def rate(cpu, mode):
    cpu.uc.mem_write(RATE_SELECTION, bytes((mode,)))
    cpu.run(RATE_SELECT)
    restore(cpu)


def restore(cpu):
    cpu.uc.mem_write(RF.RF_STATE, b"\4")
    cpu.run(TIMER_RESTORE)
    cpu.uc.mem_write(RF.RF_STATE, b"\10")


def prepare(cpu):
    if not any(start <= TIMER <= end for start, end, _ in cpu.uc.mem_regions()):
        cpu.uc.mem_map(0x53020000, 0x10000)
    cpu.run(T.MOUSE_QUEUE_REBUILD)
    cpu.uc.mem_write(RF.LINK, b"\1\1\1")
    cpu.uc.mem_write(RX_PIPE, b"\2")
    rate(cpu, 128)


def tx_end(cpu):
    previous = cpu.reg("ipsr")
    cpu.put32(RADIO + 0x21C, 1)
    cpu.setreg("ipsr", 60)
    try:
        cpu.run(RX_IRQ, count=30000)
    finally:
        cpu.setreg("ipsr", previous)


def receive(cpu, data, *, crc=True, pipe=None, execute=None):
    """Deliver one hardware-shaped RX event at the installed native vector."""
    data = bytes(data)
    assert 3 <= len(data) <= 12 and len(data) == data[0] + 1
    cpu.uc.mem_write(RF.DMA, data)
    cpu.uc.mem_write(RF.RF_STATE, b"\6")
    cpu.put32(RADIO + 0x21C, 1)
    cpu.put32(RADIO + 0xE0C, int(crc))
    cpu.put32(RADIO + 0xE10, cpu.byte(RX_PIPE) if pipe is None else pipe)
    if execute is None:
        cpu.run(RX_IRQ, count=30000)
    else:
        execute(RX_IRQ)


def consume(cpu, part, *, execute=None):
    """Route a downlink through the original CRC/pipe/PID admission and worker."""
    assert len(part) == 5
    writes = cpu.byte(RX_RING)
    header = (cpu.byte(REVERSE_PID) << 1) | (cpu.byte(TX_PID) ^ 1)
    receive(cpu, bytes((6, header)) + part, execute=execute)
    assert cpu.byte(RX_RING) == (writes + 1) & 255
    assert (cpu.run if execute is None else execute)(RX_CONSUME) == 1
    assert cpu.byte(RX_RING) == cpu.byte(RX_RING + 1)


def consume_record(cpu, part):
    """Deliver a malformed record below the RADIO length check."""
    cursor = cpu.byte(RX_RING)
    assert not (cursor - cpu.byte(RX_RING + 1)) & 255 and len(part) <= 8
    cpu.uc.mem_write(RX_RING + 2 + 11 * (cursor & 31), bytes((len(part),)) + part)
    cpu.uc.mem_write(RX_RING, bytes(((cursor + 1) & 255,)))
    assert cpu.run(RX_CONSUME) == 1
