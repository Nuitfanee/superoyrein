"""Select PONG wireless delivery at the decoded native PAW3950 sample boundary."""

from struct import pack

from superlamzu.config import protocol as P
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms.thumb import absolute_jump, call, tail
from superlamzu.sensors.pong_sensor_state import READY, SENSOR_BUSY, SENSOR_QUEUE, SENSOR_WORKER
from superlamzu.targets import pong_zero as T


OFFSET, SESSION_SIZE = 80, 84
DIRECT, OWNER = 1, 2
CAPS_FLAGS = P.F_MOTION_PATH
CALLBACK_SITES, RELEASE_SITE = (0x0E07038C, 0x0E070450), 0x0E08891E
SITES = T.MOUSE_MOTION_SITES
IRQ_END, EXCEPTION_END = T.mouse_runtime(0x0E087810), 418 + 16
BURST_RETURN = T.mouse_runtime(0x0E08AFC4) | 1
MOTION_SOURCE = 0x0E088778
MOTION_NATIVE = T.mouse_runtime(MOTION_SOURCE)
DRIVER_POINTER, PAW3950_DRIVER = 0x2300A968, 0x0E086354
CALLBACK, SAMPLE = 0x2300B4DC, 0x2300B5F0
QUEUE_USED = 32
_GUARDS = {
    **SITES,
    0x0E0676C8: bytes.fromhex("251a0023"),  # IRQ418 TIMER130
    0x0E086394: bytes.fromhex("35500023194f002349cb070e"),
    MOTION_SOURCE: bytes.fromhex("2de9f04303780646"),
    0x0E08AFC0: bytes.fromhex("01a89847"),  # Sample pointer in r0, native callback in r3.
}


def _call(address):
    return call(address, target=T.MOUSE)


def _tail(address):
    return tail(address, target=T.MOUSE)


def _release_owner(pointer, flags):
    return [f"ldrb {flags},[{pointer},#{OFFSET}]", f"tst {flags},#{OWNER}",
            "itt ne", f"bicne {flags},#{OWNER}", f"strbne {flags},[{pointer},#{OFFSET}]"]


def burst_end(return_reg, scratch, branch):
    """Qualify the decoded PAW sample and TIMER130 exception together."""
    return [
        f"ldr {scratch},={BURST_RETURN:#x}", f"cmp {return_reg},{scratch}", branch,
        ".hword 0xf3ef,0x8205", f"movw r3,#{EXCEPTION_END}", "cmp r2,r3", branch,
    ]


def sample_route(branch):
    """Only the native PAW3950 descriptor owns this sample layout."""
    return [
        f"ldr r2,={DRIVER_POINTER:#x}", "ldr r2,[r2]", f"ldr r3,={PAW3950_DRIVER:#x}",
        "cmp r2,r3", branch,
    ]


def _post(b, fifo):
    from superlamzu.delivery.pong_done_fifo import idle_lines

    return b.code("pong_motion_post", [
        "push {r0-r6,lr}", *burst_end("lr", "r2", "bne.w stock"), *sample_route("bne.w stock"),
        ".hword 0xf3ef,0x8610", "cmp r6,#0", "bne.w publish",
        ".hword 0xf3ef,0x8211", "cmp r2,#0", "bne.w publish",
        "cpsid i", *lookup("r5"), "beq.w fallback",
        f"ldrb r3,[r5,#{OFFSET}]", f"and r3,r3,#{DIRECT | OWNER}",
        f"cmp r3,#{DIRECT}", "bne.w fallback",
        f"ldr r2,={T.MOUSE_TRANSPORT:#x}", "ldrb r2,[r2]", "cmp r2,#1", "bne.w fallback",
        # A dequeued wake is no longer counted, but its worker isn't idle yet.
        f"ldr r1,={SENSOR_QUEUE:#x}", f"ldr r2,={T.MOUSE_PAW_THREAD:#x}",
        "ldr r3,[r1]", "cmp r3,r2", "bne.w fallback",
        "ldr r3,[r1,#4]", "cmp r3,r2", "bne.w fallback",
        f"ldr r3,[r1,#{QUEUE_USED}]", "cmp r3,#0", "bne.w fallback",
        *idle_lines("r2", "r3", "fallback"),
        f"ldrb r3,[r5,#{OFFSET}]", f"orr r3,r3,#{OWNER}", f"strb r3,[r5,#{OFFSET}]",
        "ldr r2,[sp]", "sub sp,#8", "ldr r1,[r2]", "ldrh r2,[r2,#4]",
        "str r1,[sp]", "strh r2,[sp,#4]", ".hword 0xf386,0x8810",
        "mov r0,sp", *_call(MOTION_NATIVE),
        "cpsid i", *_release_owner("r5", "r3"), ".hword 0xf386,0x8810",
        "add sp,#8", "pop {r0-r6,pc}",
        "fallback:", ".hword 0xf386,0x8810", "publish:", "pop.w {r0-r6,lr}", *_tail(fifo["publish"]),
        "stock:", "pop.w {r0-r6,lr}", *_tail(MOTION_NATIVE), ".ltorg",
    ])


def _release(b):
    return b.code("pong_motion_release", [
        "push {r0-r2,lr}", *lookup("r1"), "beq resume",
        ".hword 0xf3ef,0x8010", "cpsid i", *_release_owner("r1", "r2"),
        ".hword 0xf380,0x8810", "resume:", "pop.w {r0-r2,lr}", "ldrb r3,[r6,#1]",
        "cbz r3,no_lift", "add sp,#0x4c", *_tail(T.mouse_runtime(0x0E088928)),
        "no_lift:", *_tail(T.mouse_runtime(0x0E088A4A)), ".ltorg",
    ])


def _control(b):
    return b.code("pong_motion_control", [
        "push {r4-r6,lr}", "mov r4,r0", "ldrb r3,[r4,#6]", "cmp r3,#0", "bne bad",
        "ldrb r3,[r4,#3]", "ldrb r2,[r4,#5]", f"cmp r2,#{P.GET}", "beq get",
        f"cmp r2,#{P.SET}", "bne bad", "cmp r3,#3", "bne bad",
        "ldrb r6,[r4,#8]", "cmp r6,#1", "bhi bad", *lookup("r5"), "bne select",
        "cmp r6,#0", "beq reply", *_call(b.session["ensure"]), "cmp r0,#0", "beq bad",
        "mov r5,r0", "select:", ".hword 0xf3ef,0x8010", "cpsid i", f"ldrb r3,[r5,#{OFFSET}]",
        f"bic r3,r3,#{DIRECT}", "orrs r3,r6", f"strb r3,[r5,#{OFFSET}]", ".hword 0xf380,0x8810",
        "b reply",
        "get:", "cmp r3,#2", "bne bad", "movs r6,#0", *lookup("r5"), "beq reply",
        f"ldrb r6,[r5,#{OFFSET}]", f"ands r6,#{DIRECT}",
        "reply:", "strb r6,[r4,#8]", "movs r0,#3", "strb r0,[r4,#3]",
        "movs r0,#1", "pop {r4-r6,pc}", "bad:", "movs r0,#0", "pop {r4-r6,pc}", ".ltorg",
    ])


def handler(metadata):
    """Register the native PONG path selector in the group-1 dispatcher."""
    return (P.MOTION_PATH, "motion_path", [
        "motion_path:", "mov r0,r4", *_call(metadata["control"]),
        "cmp r0,#1", "bne.w bad", "pop {r0-r4,pc}",
    ])


def _validate_guards(image):
    for site, expected in _GUARDS.items():
        if any(image.mem.get(site + i) != byte for i, byte in enumerate(expected)):
            raise ValueError(f"PONG motion preimage changed at {site:#x}")


def install(b, *, fifo=None):
    if (b.target.model, b.target.role) != (T.MOUSE.model, T.MOUSE.role):
        raise ValueError("PONG motion routing requires the PONG Mouse APP")
    if getattr(b, "session", {}).get("bytes", 0) < SESSION_SIZE:
        raise ValueError("PONG motion routing requires its native session offset")
    _validate_guards(b.image)
    if fifo is None:
        from . import pong_done_fifo

        fifo = pong_done_fifo.install(b)
    post, release, control = _post(b, fifo), _release(b), _control(b)
    for site in CALLBACK_SITES:
        b.patch(site, SITES[site], pack("<I", post | 1), "route native PONG PAW3950 samples")
    old = SITES[RELEASE_SITE]
    b.patch(RELEASE_SITE, old, absolute_jump(release, T.mouse_runtime(RELEASE_SITE), len(old)),
            "release wireless direct ownership before native lift processing")
    return dict(post=post, release=release, control=control, ensure=b.session["ensure"], operation=P.MOTION_PATH,
                state_offset=OFFSET, default="thread", wired="thread", persistence="session",
                fifo=True)


class _MotionReplay:
    """Execute TIMER130, PAW DMA polling, the message queue and the RF encoder."""
    SPIM, RX, TX = 0x5F9A5000, 0x2302C080, 0x2302C0C0
    FRAME, QUEUE_DATA, WAIT_DATA = 0x2302C100, 0x2302C200, 0x2302C280
    MSG, SENSOR_READY = 0x2302C290, READY
    DONE_LOOP, LIFT = 0x0E07CCA2, 0x0E068C60
    NEXT_TCB_READY = 0x0E082E98

    def __init__(self, cpu, transport=1, *, initialize=True):
        self.cpu, self.state = cpu, 0
        self.attach()
        if initialize:
            from superlamzu.sensors.pong_policy_checks import rebuild_queues

            rebuild_queues(cpu)
            cpu.uc.mem_write(T.MOUSE_TRANSPORT, bytes((transport,)))
            cpu.uc.mem_write(0x2300CE60, b"\1\1\1")
            cpu.uc.mem_write(0x2300CFEB, b"\1")

    def attach(self):
        from unicorn import UC_HOOK_CODE
        from unicorn import UC_HOOK_MEM_WRITE

        cpu = self.cpu
        for page in (T.MOUSE_TIMER, self.SPIM, 0x5F938000, 0xE000E000, 0x2FC0F000,
                     0x53028000, 0x5302C000, 0x5F99C000):
            if not any(start <= page and page + 0xFFF <= end for start, end, _ in cpu.uc.mem_regions()):
                cpu.uc.mem_map(page, 0x1000)
        if cpu.u32(SENSOR_QUEUE + 8) != 12:
            cpu.run(0x0E082A2E, SENSOR_QUEUE, self.QUEUE_DATA, 12, 10)
        cpu.uc.mem_write(T.MOUSE_REPORT_DIVIDER, b"\1")
        cpu.uc.mem_write(T.MOUSE_TIMER_READY, b"\1\x08")
        cpu.uc.mem_write(self.SENSOR_READY, b"\1")
        for addr, value in ((0x23005784, self.SPIM), (0x23009FC8, self.RX), (0x23009FCC, self.TX),
                            (0x23009FD0, 1), (0x23009FD4, 1)):
            cpu.put32(addr, value)
        cpu.put32(DRIVER_POINTER, PAW3950_DRIVER)
        cpu.put32(CALLBACK, int.from_bytes(cpu.image.get(CALLBACK_SITES[0], 4), "little"))
        cpu.stub(0x0E0827C6)  # PAW chip-select setup/hold delay.
        self.trace = []
        self.chip = b"\xa0\xb7" + bytes(10)
        for address, watch in ((MOTION_NATIVE, self._callback), (self.LIFT, self._lift)):
            cpu.add_hook(UC_HOOK_CODE, watch, begin=address, end=address)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._start, begin=self.SPIM, end=self.SPIM)

    def _start(self, _uc, _kind, _address, _size, value, _data):
        assert value == 1
        cpu, spim = self.cpu, self.SPIM
        tx, read = cpu.u32(spim + 0x740), cpu.u32(spim + 0x708)
        if tx:
            assert (tx, read, cpu.byte(cpu.u32(spim + 0x73C))) == (1, 0, 0x16)
        else:
            assert read in (6, 12)
            cpu.uc.mem_write(cpu.u32(spim + 0x704), self.chip[:read])
        cpu.put32(spim + 0x108, 1)

    def _callback(self, *_):
        cpu = self.cpu
        src = cpu.reg("r0")
        self.trace.append(("callback", cpu.reg("ipsr"), src, self.flags(),
                           bytes(cpu.uc.mem_read(src, 6)), cpu.reg("primask"), cpu.reg("basepri")))

    def _lift(self, *_):
        self.trace.append(("lift", self.flags()))

    def flags(self):
        return self.cpu.byte(self.state + OFFSET) if self.state else 0

    def pending_sensor(self):
        return self.cpu.u32(SENSOR_QUEUE + QUEUE_USED)

    def wait(self, *, another=False):
        cpu = self.cpu
        assert not self.pending_sensor()
        node = T.MOUSE_PAW_THREAD + 0x100 if another else T.MOUSE_PAW_THREAD
        cpu.uc.mem_write(SENSOR_QUEUE, pack("<II", node, node))
        cpu.uc.mem_write(node, pack("<II", SENSOR_QUEUE, SENSOR_QUEUE))
        cpu.uc.mem_write(self.WAIT_DATA, bytes(12))
        cpu.put32(node + 0x10, self.WAIT_DATA)
        # Native put copies the event and delinks the waiter. Scheduling the
        # suspended thread itself is outside this instruction replay.
        cpu.stub(self.NEXT_TCB_READY)
        cpu.stub(0x0E07B9DC, effect=lambda c: c.setreg("basepri", c.reg("r1")))
        return node

    def post(self, event, a=0, b=0):
        from superlamzu.sensors.pong_sensor_state import POST

        self.cpu.uc.mem_write(self.MSG, pack("<III", event, a, b))
        return self.cpu.run(POST, self.MSG, 0, 0, 0)

    def prime(self, x, y, *, lift=False):
        status = 0xA8 if lift else 0xA0
        self.chip = bytes((status, 0xB7)) + pack("<hh", x, y) + bytes(6)
        self.cpu.put32(T.MOUSE_TIMER + 0x140, 1)

    def end(self, x, y, *, lift=False, exception=EXCEPTION_END):
        cpu = self.cpu
        self.prime(x, y, lift=lift)
        prior = cpu.reg("ipsr")
        cpu.setreg("ipsr", exception)
        try:
            cpu.run(IRQ_END, count=100000)
        finally:
            cpu.setreg("ipsr", prior)
        assert not cpu.u32(T.MOUSE_TIMER + 0x140) and not cpu.u32(SENSOR_BUSY)

    def resume_done(self):
        cpu = self.cpu
        callsite = T.MOUSE_SENSOR_RECEIVE_SITE
        cpu.ends.add(callsite)
        try:
            cpu.run(SENSOR_WORKER)
        finally:
            cpu.ends.remove(callsite)
        assert cpu.reg("pc") == callsite and cpu.u32(self.WAIT_DATA)
        cpu.uc.mem_write(cpu.reg("sp") + 4, bytes(cpu.uc.mem_read(self.WAIT_DATA, 12)))
        cpu.uc.mem_write(self.WAIT_DATA, bytes(12))
        cpu.setreg("r0", 0)
        cpu.ends.add(self.DONE_LOOP)
        try:
            cpu.uc.emu_start(callsite + 5, cpu.stop, count=100000)
            assert cpu.reg("pc") == self.DONE_LOOP
        finally:
            cpu.ends.remove(self.DONE_LOOP)

    def consume(self):
        from unicorn import UC_HOOK_CODE

        cpu = self.cpu
        if not self.pending_sensor():
            return self.resume_done()
        visits = 0

        def once(_uc, _address, *_):
            nonlocal visits
            visits += 1
            if visits == 2:
                cpu.ends.add(self.DONE_LOOP)
                cpu.uc.emu_stop()

        handle = cpu.uc.hook_add(UC_HOOK_CODE, once, begin=self.DONE_LOOP, end=self.DONE_LOOP)
        try:
            cpu.run(SENSOR_WORKER, count=100000)
            assert cpu.reg("pc") == self.DONE_LOOP and visits == 2
        finally:
            cpu.uc.hook_del(handle)
            cpu.ends.discard(self.DONE_LOOP)

    def pump(self):
        if self.pending_sensor() or self.cpu.u32(self.WAIT_DATA):
            self.consume()

    def frame(self):
        self.cpu.uc.mem_write(self.FRAME, b"\xa5" * 16)
        status = self.cpu.run(T.mouse_runtime(0x0E088F14), self.FRAME, 0)
        length = self.cpu.byte(self.FRAME) + 1 if status else 8
        return status, bytes(self.cpu.uc.mem_read(self.FRAME, length))


def verify(candidate, original, *, metadata):
    """Replay exported op10 through native USB, TIMER130 and worker delivery."""
    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_policy import _FeatureReplay, _packet, replay_layout

    if not __debug__:
        raise RuntimeError("PONG motion verification requires Python without -O")
    _validate_guards(original)
    for name in ("release", "post", "control", "ensure"):
        entry = metadata[name]
        if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
            raise ValueError("PONG motion entry is outside the APP tail")
    for site in CALLBACK_SITES:
        if candidate.get(site, 4) != pack("<I", metadata["post"] | 1):
            raise ValueError(f"PONG motion replay requires the recorded hook at {site:#x}")
    width = len(SITES[RELEASE_SITE])
    if candidate.get(RELEASE_SITE, width) != absolute_jump(metadata["release"], T.mouse_runtime(RELEASE_SITE), width):
        raise ValueError("PONG motion replay requires the recorded lift callback")

    op = (0, P.MOTION_PATH)
    layout = replay_layout()
    with Arm(original, layout=layout) as stock, Arm(candidate, layout=layout) as patched:
        before, after = _MotionReplay(stock), _MotionReplay(patched)
        config = _FeatureReplay(patched)

        def selected(command, wanted, *args):
            reply = bytes((0xA1, 0, 0, 3, P.GROUP, command, *op, wanted))
            assert config.exchange(command, (*op, *args)) == reply.ljust(64, b"\0")

        def bad(command, request):
            assert config.exchange(command, request) == b"\xa2" + _packet(command, request)[1:]

        bad(P.SET, (*op, 2))
        selected(P.GET, 0)
        bad(P.SET, (*op, 1))
        before.end(9, -11)
        after.end(9, -11)
        assert not after.trace and after.pending_sensor() == 1
        after.consume()
        assert before.trace[0][:2] == ("callback", EXCEPTION_END)
        assert after.trace[0][:2] == ("callback", 0) and before.trace[0][3:] == after.trace[0][3:]
        assert before.frame() == after.frame()
        assert patched.run(T.MOUSE_HEAP_INIT) == 0
        selected(P.SET, 1, 1)
        after.state = patched.run(metadata["ensure"])
        assert after.state and after.flags() == DIRECT
        after.trace.clear()
        after.end(5, -1)
        assert not after.trace and after.pending_sensor() == 1
        after.consume()
        before.end(5, -1)
        assert after.frame() == before.frame()

        after.trace.clear()
        waiter = after.wait()
        after.end(5, 7, lift=True)
        assert patched.u32(SENSOR_QUEUE) == waiter and not after.pending_sensor()
        first, lift = after.trace
        assert first[:2] == ("callback", EXCEPTION_END) and first[3:] == (
            DIRECT | OWNER, b"\1\1" + pack("<hh", 5, 7), 0, 0)
        assert patched.layout.stack - 0x400 < first[2] < patched.layout.stack
        assert lift == ("lift", DIRECT) and after.flags() == DIRECT
        before.end(5, 7, lift=True)
        assert after.frame() == before.frame()

        patched.uc.mem_write(T.MOUSE_TRANSPORT, b"\0")
        after.trace.clear()
        after.end(6, 3)
        assert not after.trace and patched.u32(SENSOR_QUEUE) == SENSOR_QUEUE
        after.consume()
        assert after.trace[0][:2] == ("callback", 0) and after.trace[0][3] == DIRECT
        selected(P.SET, 0, 0)
        selected(P.GET, 0)
        assert not patched.reg("primask") and not patched.reg("basepri")
    return dict(result="PASS", operation=P.MOTION_PATH, default="thread", wireless="direct-when-idle",
                wired="thread", scoped_native_waiter=True, lift_owner_released=True,
                done_storage="eight-sample-fifo", persistence="session")
