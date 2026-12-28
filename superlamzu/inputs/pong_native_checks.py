"""Compare the PONG input paths with the original APP, from GPIO to native Q0."""

from unicorn import UC_HOOK_MEM_WRITE

from superlamzu.platforms.emulation import Arm
from superlamzu.sensors.pong_policy_checks import rebuild_queues
from superlamzu.targets.pong_zero import MOUSE_QUEUE_BASE, MOUSE_QUEUE_STRIDE, MOUSE_TRANSPORT, mouse_runtime

MAP_QUEUE, MAP_BUFFER, PRESS = 0x23009EE4, 0x23009F0C, mouse_runtime(0x0E08745C)
PHYSICAL, BINDING = 0x2300A988, 0x2302B000
BUTTON_WORKER, RELEASE_RETURN = 0x0E069BD0, 0x0E069DF2
Q0, LINK, DMA = MOUSE_QUEUE_BASE, 0x2300CE60, 0x2300CEA6
BUTTON_INIT, GPIOTE_INIT = 0x0E069818, 0x0E06AB94
BUTTON_SETTLE, BUTTON_BINDINGS = 0x2300B605, 0x2300B6AD
MAP_INIT, MAP_TAKE = 0x0E082A2E, 0x0E07ADD8
DESCRIPTORS, CHANNELS, GPIOTE = 0x23009EAC, 0x230061A0, 0x2300577C
SCAN_MODE = 0x230081A5

# The fall-throughs and internal branch destinations are part of each routine.
NATIVE_WINDOWS = (
    (0x0E0670D4, 0x0E0670D8), (0x0E067708, 0x0E06770C),
    (BUTTON_INIT, 0x0E069A48), (BUTTON_WORKER, 0x0E069E1E),
    (0x0E06A674, 0x0E06A6EC), (0x0E06A6EC, 0x0E06A750),
    (GPIOTE_INIT, 0x0E06ABE0), (0x0E06DA92, 0x0E06DAA6),
    (0x0E086A4C, 0x0E086B8C), (0x0E086D0C, 0x0E086F54),
    (0x0E087350, 0x0E087598), (0x0E089F90, 0x0E08A004),
    (0x0E08A8A0, 0x0E08A910), (0x0E08BF8C, 0x0E08BF9A),
)


class OpticalReplay:
    SAMPLE_EVENT, GPIO = 0x5F9B2144, 0x5F93800C
    P2_IN = GPIO + 0x400
    TASK, EVENT = 0x53025000, 0x53025100

    def __init__(self, cpu, *, paired=False, wireless=True):
        self.cpu = cpu
        if not paired:
            for address, size in ((0x53020000, 0x10000), (0x5F938000, 4096), (0x5F99C000, 8192),
                                  (0xE000E000, 4096), (0x2FC0F000, 4096)):
                cpu.uc.mem_map(address, size)
            rebuild_queues(cpu)
            cpu.uc.mem_write(LINK, b"\1\1\1")
            cpu.uc.mem_write(MOUSE_TRANSPORT, bytes((wireless, not wireless)))
        cpu.uc.mem_map(0x5F9B2000, 4096)
        cpu.uc.mem_map(0x5F934000, 4096)
        # Cold setup at the native 0x0E06CA14 call site publishes the GPIO
        # descriptors, released states and mapper queue. Only task creation
        # is suppressed; the replay explicitly schedules the mapper worker.
        create = 0x0E07B594
        previous = cpu.stubs.get(create)
        cpu.stub(create)
        try:
            cpu.run(BUTTON_INIT, count=80_000)
        finally:
            if previous is None:
                del cpu.stubs[create]
            else:
                cpu.stubs[create] = previous
        assert cpu.u32(MAP_QUEUE + 16) == MAP_BUFFER and not cpu.u32(MAP_QUEUE + 32)
        assert (cpu.u32(0x23009E9C), cpu.u32(0x23009E98)) == (CHANNELS + 14, GPIOTE)
        self.keys = []
        for index, pin in enumerate((3, 1)):
            descriptor = CHANNELS + 7 * index
            assert cpu.u32(DESCRIPTORS - 4 * index) == descriptor
            assert (cpu.byte(descriptor + 1), cpu.byte(descriptor + 2)) == (2, pin)
            encoded = cpu.byte(descriptor + 6)
            assert encoded == 0x82 + index
            key = encoded & 0x7F
            assert cpu.byte(BUTTON_SETTLE + 12 * key) == 1
            self.keys.append(key)
            # Simulate the two ordinary button bindings, not a saved profile.
            cpu.uc.mem_write(BUTTON_BINDINGS + 16 * key, bytes((1, 0, 1, 0, 1 << index)))
        cpu.run(GPIOTE_INIT)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._trigger, begin=self.TASK, end=self.TASK + 4)

    def _trigger(self, _uc, _access, address, size, value, _user):
        if size == 4 and value == 1:
            self.cpu.put32(self.EVENT + address - self.TASK, 1)

    def scan(self, mask, order=0):
        c = self.cpu
        c.uc.mem_write(SCAN_MODE, bytes((order,)))
        pressed = ((mask & 1) << 3) | (mask & 2)
        c.put32(self.P2_IN, (c.u32(self.P2_IN) | 0xA) ^ pressed)
        c.put32(self.SAMPLE_EVENT, 1)
        try:
            c.setreg("ipsr", 16 + 434)
            c.run(c.u32(0x0E067708) & ~1)
            events = (c.u32(self.EVENT), c.u32(self.EVENT + 4))
            c.setreg("ipsr", 16 + 37)
            c.run(c.u32(0x0E0670D4) & ~1)
        finally:
            c.setreg("ipsr", 0)
        assert not (c.u32(self.SAMPLE_EVENT) or c.u32(self.EVENT) or c.u32(self.EVENT + 4))
        assert not c.reg("primask") and not c.reg("basepri")
        return events

    def release(self, index):
        c = self.cpu
        c.uc.mem_write(BINDING, bytes((index + 1, 0, 0, 0, 0)))
        c.run(PRESS, 1, 0, self.keys[index], BINDING)
        c.ends.add(RELEASE_RETURN)
        try:
            assert c.run(BUTTON_WORKER) == 1 and c.reg("pc") == RELEASE_RETURN
        finally:
            c.ends.remove(RELEASE_RETURN)


def verify(candidate, original):
    from superlamzu.sensors.pong_policy import replay_layout

    for start, end in NATIVE_WINDOWS:
        for address in range(start, end):
            if candidate.mem.get(address) != original.mem.get(address):
                raise ValueError(f"PONG native input changed at {address:#x}")
    # Live Delta can replace the fixed-put prologue for Q2. Both native
    # input rings must still have the same ordering and full-queue boundary.
    traces = []
    for image in (original, candidate):
        with Arm(image, layout=replay_layout()) as c:
            rebuild_queues(c)
            trace = []
            for index in (0, 1):
                queue = Q0 + index * MOUSE_QUEUE_STRIDE
                capacity = c.byte(queue + 2)
                assert 1 < capacity <= (MOUSE_QUEUE_STRIDE - 4) // 12
                for n in range(capacity + 2):
                    c.uc.mem_write(BINDING, bytes((n,)))
                    result = c.run(mouse_runtime(0x0E08A898), index, BINDING, 1)
                    assert result == int(n < capacity - 1)
                for n in range(capacity):
                    result = c.run(mouse_runtime(0x0E08AAD0), index, BINDING, 1)
                    assert result == int(n < capacity - 1)
                    if result:
                        assert c.byte(BINDING) == n
                trace.append(bytes(c.uc.mem_read(queue, MOUSE_QUEUE_STRIDE)))
            traces.append(trace)
    assert traces[0] == traces[1]
    cases = 0
    for wireless in (False, True):
        for order in (0, 2):
            for mask in (1, 2, 3):
                states = []
                for image in (original, candidate):
                    with Arm(image, layout=replay_layout()) as c:
                        keys = OpticalReplay(c, wireless=wireless)
                        c.put32(0x5302855C, 40)
                        events = keys.scan(mask, order)
                        assert events == (mask & 1, mask >> 1)
                        assert c.u32(PHYSICAL) == mask
                        assert c.u32(MAP_QUEUE + 32) == mask.bit_count()
                        assert keys.scan(mask, order) == (0, 0)
                        states.append((bytes(c.uc.mem_read(Q0, MOUSE_QUEUE_STRIDE)), bytes(c.uc.mem_read(DMA, 8)),
                                       c.u32(MAP_QUEUE + 32), c.u32(PHYSICAL)))
                assert states[0] == states[1]
                cases += 1
    return dict(unchanged_windows=len(NATIVE_WINDOWS), gpio_cases=cases, native_input_rings=2)
