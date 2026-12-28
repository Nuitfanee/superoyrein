"""Exercise the native CPURAD queue writers around all reserved queue bytes."""

from . import pong_receiver_native as native


def verify_radio_ownership(cpu, addresses):
    """Bounds and native writer replay for the .11 RF rings, not USB tags."""
    base = native.RADIO_QUEUE1 - 640
    pads = {base + n * 640 + offset for n in range(3) for offset in (6, 7, 637, 638, 639)}
    assert len(set(addresses)) == len(addresses), "overlapping CPURAD RF owners"
    assert set(addresses) <= pads, "CPURAD RF owner outside native queue padding"
    for value, address in enumerate(addresses, 1):
        cpu.uc.mem_write(address, bytes((value,)))
    put, pop = map(native.receiver_runtime, (0x0E0C5F00, 0x0E0C5E04))
    source, result = 0x23017E40, 0x23017E80
    for queue in range(3):
        header = base + queue * 640
        assert cpu.run(native.RADIO_QUEUE_INIT, queue) == header + 12
        assert bytes(cpu.uc.mem_read(header, 6)) == bytes.fromhex("000100001919")
        for i in range(26):
            payload = bytes((queue, i)) + bytes(range(23))
            cpu.uc.mem_write(source, payload)
            assert cpu.run(put, queue, source, len(payload)) == 1
            assert cpu.run(pop, queue, result, len(payload)) == 1
            assert bytes(cpu.uc.mem_read(result, len(payload))) == payload
        assert cpu.byte(header + 3) == 1
    for value, address in enumerate(addresses, 1):
        assert cpu.byte(address) == value, hex(address)
    cpu.run(native.COLD_CLEAR, count=250000)
    assert not any(cpu.byte(address) for address in addresses)
