"""Guarded PONG Mouse queue2 publication and type-2 relative gather."""
from superlamzu.config import protocol as P
from superlamzu.delivery import pong_motion_queue as q2
from superlamzu.delivery.pong_motion_queue import FAST_STATUS, MACRO_BUSY, MACRO_STATE, MOTION_ACC, Q2_OWNER
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms.thumb import absolute_jump, call
from superlamzu.targets.pong_zero import MOUSE, MOUSE_LIVE_DELTA_SITES as SITES, MOUSE_QUEUE2, mouse_runtime

ENABLED, PENDING, EDGE_TAGS = 0, 1, 2
OFFSET, STATE_BYTES = 16, EDGE_TAGS + q2.SLOTS
WIRED_ACC_SITE, RF_ACC_SITE = 0x0E088640, 0x0E0886E4
REPORT_FALLBACK_SITE, REPORT_FALLBACK_RETURN = 0x0E088ACC, 0x0E088B34
WIRED_STAGING = 0x2300C9A2
NATIVE_TRANSPORT = mouse_runtime(0x0E08B23C)
RAW_SITE, FRAME_SITE = 0x0E08A898, 0x0E088F14
RAW, FRAME, COPY = map(mouse_runtime, (RAW_SITE, FRAME_SITE, 0x0E08B1AC))
HOOKS = ((RAW_SITE, "put"), (FRAME_SITE, "frame"), (WIRED_ACC_SITE, "wired_acc"),
         (RF_ACC_SITE, "rf_acc"), (REPORT_FALLBACK_SITE, "report_fallback"))
MOTION_WRITER_RETURN = mouse_runtime(0x0E089FD6) | 1
PENDING_FRAGMENT, ACTIVE_FRAME, HANDSHAKE = 0x2300CE4B, 0x2300CE4C, 0x2300CE4A
FAST_EDGE = mouse_runtime(0x0E08A6B4)
MRS_R2_PRIMASK, MSR_R2_PRIMASK = ".hword 0xf3ef,0x8210", ".hword 0xf382,0x8810"
MRS_R3_BASEPRI = ".hword 0xf3ef,0x8311"
SAVE_PRIMASK = ".hword 0xf3ef,0x8a10"  # mrs r10, primask
LOAD_PRIMASK = ".hword 0xf38a,0x8810"  # msr primask, r10


def _call(address):
    return call(address, target=MOUSE)


def _accumulator(b, name, site, prologue):
    # Native consumers snapshot and subtract in two separate critical sections.
    # A nested transport must leave the outer snapshot to its original owner.
    original = b.code(f"pong_live_delta_{name}_native", [
        *prologue, f"ldr.w pc,={mouse_runtime(site + len(SITES[site])) | 1:#x}", ".ltorg",
    ])
    return b.code(f"pong_live_delta_{name}", [
        "push {r4,lr}", f"ldr r4,={q2.ACC_OWNER:#x}",
        MRS_R2_PRIMASK, "cpsid i", "ldrb r1,[r4]", "cbnz r1,busy",
        "movs r1,#1", "strb r1,[r4]", MSR_R2_PRIMASK,
        *_call(original), MRS_R2_PRIMASK, "cpsid i", "movs r1,#0", "strb r1,[r4]",
        MSR_R2_PRIMASK, "pop {r4,pc}",
        "busy:", MSR_R2_PRIMASK, "movs r0,#0", "pop {r4,pc}", ".ltorg",
    ])


def _report_fallback(b):
    # IRQ418 must not clear the shared wired staging buffer before checking
    # the current accumulator owner. The PAW callback branch is upstream.
    resume = mouse_runtime(REPORT_FALLBACK_SITE + len(SITES[REPORT_FALLBACK_SITE]))
    done = mouse_runtime(REPORT_FALLBACK_RETURN)
    return b.code("pong_live_delta_report_fallback", [
        "push {r3,lr}", f"ldr r3,={q2.ACC_OWNER:#x}", "ldrb r3,[r3]", "cbnz r3,busy",
        "ldr r3,[sp]", *_call(NATIVE_TRANSPORT), "ldr.w lr,[sp,#4]", "add sp,#8",
        "mov r3,r0", "cmp r0,#0", f"ldr.w pc,={resume | 1:#x}",
        "busy:", "pop.w {r3,lr}", f"ldr.w pc,={done | 1:#x}", ".ltorg",
    ])


def _writer(b):
    # The static owner covers raw Q2 admission before a session can exist.
    # Choose the slot and its tag under the same mask as the claim.
    return b.code("pong_live_delta_put", [
        "cmp r0,#2", "bne.w native", "push {r3,lr}",
        "cmp r1,#0", "beq.w original", "cmp r2,#0", "beq.w original",
        f"cmp r2,#{q2.SLOT_BYTES}", "bhi.w original",
        "push {r4-r8,r10,r11,lr}", f"ldr r7,={MOUSE_QUEUE2:#x}",
        *q2.geometry("r7", "r3", "fallback"), "mov r5,r1", "mov r6,r2",
        ".hword 0xf3ef,0x8811", "movs r3,#0x60", ".hword 0xf383,0x8812", "isb",
        SAVE_PRIMASK, "cpsid i", "mov.w r11,#0", *lookup("r4"),
        "it ne", f"ldrbne r11,[r4,#{OFFSET + ENABLED}]", *q2.owner_gate("r3", "reject"),
        f"ldrb r0,[r7,#{q2.WRITE}]", f"cmp r0,#{q2.SLOTS}", "bhs reject",
        f"ldrb r1,[r7,#{q2.READ}]", f"cmp r1,#{q2.SLOTS}", "bhs reject",
        "mov r3,r0", *q2.advance("r3"), "cmp r3,r1", "beq reject",
        "cmp r11,#1", "bne untagged", "cmp r6,#4", "bne opaque",
        f"ldr r3,={MOTION_WRITER_RETURN:#x}", "cmp lr,r3", "bne opaque",
        f"ldrb r3,[r4,#{OFFSET + PENDING}]", "cmp r3,#0", "bne tagged",
        *q2.input_busy("r3", "tagged"), "movs r3,#0", "b consume_edge",
        "opaque:", "movs r3,#2", "b reserve",
        "untagged:", "movs r3,#0", "b reserve", "tagged:", "movs r3,#1",
        "consume_edge:", "movs r2,#0", f"strb r2,[r4,#{OFFSET + PENDING}]",
        "reserve:",
        "mov r11,r3", f"ldr r3,={Q2_OWNER:#x}", "movs r2,#1", "strb r2,[r3]", LOAD_PRIMASK,
        "mov r2,r6", "mov r6,r0", f"movs r3,#{q2.SLOT_BYTES}", "mla r0,r6,r3,r7", f"adds r0,#{q2.HEADER}",
        "mov r1,r5", *_call(COPY),
        SAVE_PRIMASK, "cpsid i", "cmp r4,#0", "beq cursor",
        f"add.w r0,r4,#{OFFSET + EDGE_TAGS}", "strb r11,[r0,r6]", "cursor:",
        *q2.advance("r6"), "dmb", f"strb r6,[r7,#{q2.WRITE}]",
        "movs r3,#0", f"ldr r1,={Q2_OWNER:#x}", "strb r3,[r1]",
        "movs r0,#1",
        "b release", "reject:", "cmp r11,#1", "itt eq", "moveq r3,#1",
        f"strbeq r3,[r4,#{OFFSET + PENDING}]", "movs r0,#0",
        "release:", LOAD_PRIMASK, ".hword 0xf388,0x8811", "isb",
        "pop.w {r4-r8,r10,r11,lr}", "pop {r3,pc}",
        "fallback:", "pop.w {r4-r8,r10,r11,lr}",
        "original:", "pop.w {r3,lr}", "native:", "push.w {r4-r8,lr}", f"mov.w r4,#{q2.QUEUE_STRIDE}",
        f"ldr.w pc,={(RAW + 8) | 1:#x}", ".ltorg",
    ])


def _gather(b):
    # Merge into the next live cell before advancing the read cursor. The
    # original frame builder still owns single/double pops and wire format.
    return b.code("pong_live_delta_gather", [
        "push.w {r4-r11,lr}", "mov r4,r0", f"ldr r5,={MOUSE_QUEUE2:#x}",
        f"add.w r11,r4,#{OFFSET + EDGE_TAGS}", f"movs r6,#{q2.SLOTS - 1}",
        "next:", SAVE_PRIMASK, "cpsid i",
        *q2.geometry("r5", "r0", "out"), *q2.input_busy("r0", "edge"),
        f"ldrb r0,[r4,#{OFFSET + PENDING}]", "cmp r0,#0", "bne.w out",
        *q2.owner_gate("r0", "out"),
        f"ldrb r0,[r5,#{q2.READ}]", f"ldrb r1,[r5,#{q2.WRITE}]",
        f"cmp r0,#{q2.SLOTS}", "bhs out", f"cmp r1,#{q2.SLOTS}", "bhs out",
        "cmp r0,r1", "beq out", "mov r7,r0", *q2.advance("r7"), "cmp r7,r1", "beq out",
        "ldrb.w r9,[r11,r0]", "cmp r9,#2", "bhs out", "ldrb.w r2,[r11,r7]", "cbnz r2,out",
        f"movs r3,#{q2.SLOT_BYTES}", "mla r0,r0,r3,r5", "mla r8,r7,r3,r5",
        f"ldr r0,[r0,#{q2.HEADER}]", "cbz r0,out", f"ldr.w r1,[r8,#{q2.HEADER}]", "cbz r1,out",
        "smulbt r2,r0,r1", "smultb r3,r0,r1", "cmp r2,r3", "bne out",
        "eor r2,r0,r1", "tst r2,#0x80008000", "bne out",
        "sxth r2,r0", "sxth r3,r1", "adds r2,r2,r3", "sxth r3,r2", "cmp r3,r2", "bne out",
        "asrs r0,r0,#16", "add r0,r0,r1,asr #16", "sxth r3,r0", "cmp r3,r0", "bne out",
        "uxth r2,r2", "orr r2,r2,r0,lsl #16", f"str.w r2,[r8,#{q2.HEADER}]",
        "strb.w r9,[r11,r7]", "dmb", f"strb r7,[r5,#{q2.READ}]",
        LOAD_PRIMASK, "subs r6,#1", "bne.w next", "b done",
        "edge:", "movs r0,#1", f"strb r0,[r4,#{OFFSET + PENDING}]",
        "out:", LOAD_PRIMASK, "done:", "pop.w {r4-r11,pc}", ".ltorg",
    ])


def _frame(b, gather):
    return b.code("pong_live_delta_frame", [
        "push.w {r0-r4,lr}", "mrs r4,apsr", "cbz r0,native", *lookup("r0"), "beq native",
        f"ldrb r3,[r0,#{OFFSET + ENABLED}]", "cmp r3,#1", "bne native",
        f"ldr r3,={HANDSHAKE:#x}", "ldrb r3,[r3]", "cbnz r3,native",
        f"ldr r3,={PENDING_FRAGMENT:#x}", "ldrb r3,[r3]", "cbnz r3,native",
        *_call(gather),
        "native:", "msr apsr_nzcvq,r4", "pop.w {r0-r4,lr}",
        "push.w {r0-r8,lr}", "mov r6,r1", "mov r4,r0", f"ldr.w pc,={(FRAME + 8) | 1:#x}", ".ltorg",
    ])


def _command(b):
    from superlamzu.delivery import pong_motion

    owners = []
    if b.session["bytes"] >= pong_motion.SESSION_SIZE:
        owners += [f"ldrb r0,[r5,#{pong_motion.OFFSET}]", f"tst r0,#{pong_motion.OWNER}", "bne busy"]
    return q2.format_control(
        b, "pong_live_delta_control", mode=OFFSET + ENABLED, current=["cmp r6,r2"],
        owners=owners, publish=[f"strb r0,[r5,#{OFFSET + PENDING}]"],
        reply=[f"movs r0,#{P.LIVE_DELTA_VERSION}", "strb r0,[r4,#8]", "strb r6,[r4,#9]",
               "movs r0,#0", "strb r0,[r4,#10]", "movs r0,#5", "strb r0,[r4,#3]"],
    )


def handler(metadata):
    """Register op16 in the PONG Mouse group-1 dispatcher."""
    return (P.LIVE_DELTA, "live_delta_control", [
        "live_delta_control:", "mov r0,r4", *_call(metadata["command"]),
        "cmp r0,#1", "bne.w bad", "pop {r0-r4,pc}",
    ])


def _validate_sites(image):
    for site, before in SITES.items():
        if any(image.mem.get(site + i) != byte for i, byte in enumerate(before)):
            raise ValueError(f"PONG live-delta preimage changed at {site:#x}")


def _veneer(site, entry):
    return absolute_jump(entry, mouse_runtime(site), len(SITES[site]))


def install(b):
    """Install disabled-by-default hooks; the shared setting owner opts in."""
    if (b.target.model, b.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG live-delta requires the PONG Mouse APP")
    if getattr(b, "session", {}).get("bytes", 0) < OFFSET + STATE_BYTES:
        raise ValueError("PONG live-delta requires its reserved native session bytes")
    _validate_sites(b.image)
    put, gather = _writer(b), _gather(b)
    installed = dict(put=put, gather=gather, frame=_frame(b, gather),
                     wired_acc=_accumulator(b, "wired_acc", WIRED_ACC_SITE,
                                            ["push {r0-r2,r4-r7,lr}", MRS_R3_BASEPRI, "movs r2,#0x60"]),
                     rf_acc=_accumulator(b, "rf_acc", RF_ACC_SITE,
                                         ["mov r1,r0", "push {r3-r7,lr}", MRS_R3_BASEPRI]),
                     report_fallback=_report_fallback(b),
                     command=_command(b), accumulator_owner=q2.ACC_OWNER,
                     operation=P.LIVE_DELTA, owner=Q2_OWNER, state_offset=OFFSET, state_bytes=STATE_BYTES,
                     queue=MOUSE_QUEUE2, queue_slots=q2.SLOTS, relative_type=2, persistence="session")
    for site, name in HOOKS:
        b.patch(site, SITES[site], _veneer(site, installed[name]), "guard PONG live-delta queue ownership")
    return installed


class _QueueReplay:
    """Execute native Q2 put and RF scheduling, mapping only the RF MMIO page."""
    from superlamzu.targets.pong_zero import MOUSE_QUEUE_REBUILD as QUEUE_INIT

    SENDER, FRAME = mouse_runtime(0x0E089F90), FRAME
    LINK, PACKET, OUTPUT = 0x2300CE60, 0x2302C000, 0x2302C100
    TX_IRQ, RF_STATE, TX_TRIGGER = mouse_runtime(0x0E08A69C), 0x2300CFE6, 0x53028158
    FROZEN, DMA = 0x2300CF26, 0x2300CFA6
    RATE_MODE, RATE, SLOT_US = 0x2300CFEB, 0x2300CFED, 0x2300B5EE
    NATIVE_RF_STATUS = 0x5302C520

    def __init__(self, cpu):
        self.cpu = cpu
        cpu.run(self.QUEUE_INIT)
        cpu.uc.mem_map(0x53020000, 0x10000)
        cpu.uc.mem_write(self.LINK, b"\1\1\1")
        cpu.uc.mem_write(self.SLOT_US, (250).to_bytes(2, "little"))

    def packet(self, message, payload, *, scratch=0):
        address = self.PACKET + scratch * 0x40
        self.cpu.uc.mem_write(address, payload)
        return self.SENDER, (message, address)

    def motion(self, x, y, *, scratch=0):
        from struct import pack

        return self.packet(9, bytes(4) + pack("<hh", x, y), scratch=scratch)

    def send(self, x, y):
        call, args = self.motion(x, y)
        return self.cpu.run(call, *args)

    def input(self, message, value):
        offset = {7: 2, 8: 3}[message]
        scratch = bytearray(8)
        scratch[offset] = value
        call, args = self.packet(message, bytes(scratch))
        return self.cpu.run(call, *args)

    def frame(self, *, double=False):
        self.cpu.uc.mem_write(self.OUTPUT, b"\xa5" * 12)
        self.cpu.uc.mem_write(ACTIVE_FRAME, b"\0")
        sent = self.cpu.run(self.FRAME, self.OUTPUT, int(double))
        return bytes(self.cpu.uc.mem_read(self.OUTPUT, self.cpu.byte(self.OUTPUT) + 1 if sent else 8))

    def xy(self):
        from struct import unpack

        return unpack("<hh", self.frame()[4:8])

    def wire(self, state):
        cpu = self.cpu
        cpu.uc.mem_write(self.RF_STATE, bytes((state,)))
        cpu.uc.mem_write(self.DMA, b"\xa5" * 12)
        cpu.put32(self.TX_TRIGGER, 1)
        cpu.run(self.TX_IRQ, count=30000)
        length = cpu.byte(self.DMA)
        return bytes(cpu.uc.mem_read(self.DMA, length + 1 if 2 <= length <= 11 else 8))

    def fast(self, value, *, immediate=False, mode=1):
        self.cpu.uc.mem_write(self.RATE_MODE, bytes((mode,)))
        self.cpu.put32(self.NATIVE_RF_STATUS, 0 if immediate else 1)
        assert self.cpu.run(FAST_EDGE, value) == 1
        assert self.cpu.byte(FAST_STATUS) == value
        return bytes(self.cpu.uc.mem_read(self.DMA, 4))

    def header(self):
        return tuple(self.cpu.uc.mem_read(MOUSE_QUEUE2, q2.HEADER))


def verify(candidate, original, *, metadata):
    """Check the exported image through the original USB, input and RF IRQ paths."""
    from struct import pack

    from superlamzu.delivery.pong_motion import EXCEPTION_END
    from superlamzu.platforms.emulation import Arm
    from superlamzu.sampling import pong_wired_phase
    from superlamzu.sensors.pong_policy import _FeatureReplay, _packet, replay_layout
    from superlamzu.targets.pong_zero import MOUSE_HEAP_INIT

    if not __debug__:
        raise RuntimeError("PONG live-delta verification requires Python without -O")
    _validate_sites(original)
    for name in ("gather", "command", *(key for _, key in HOOKS)):
        entry = metadata[name]
        if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
            raise ValueError("PONG live-delta entry is outside the APP tail")
    for site, name in HOOKS:
        if candidate.get(site, len(SITES[site])) != _veneer(site, metadata[name]):
            raise ValueError("PONG live-delta replay requires the recorded hook veneers")

    op = (0, P.LIVE_DELTA)
    layout = replay_layout()
    with Arm(original, layout=layout) as stock, Arm(candidate, layout=layout) as patched:
        before, after = _QueueReplay(stock), _QueueReplay(patched)
        config = _FeatureReplay(patched)

        def selected(command, choice, *args):
            payload = (*op, P.LIVE_DELTA_VERSION, choice, 0)
            reply = bytes((0xA1, 0, 0, len(payload), P.GROUP, command, *payload))
            assert config.exchange(command, (*op, *args)) == reply.ljust(64, b"\0")

        def busy(choice):
            assert config.exchange(P.SET, (*op, choice)) == b"\xa2" + _packet(P.SET, (*op, choice))[1:]

        selected(P.GET, 0)
        busy(1)
        patched.run(MOUSE_HEAP_INIT)
        assert before.send(3, -5) == after.send(3, -5) == 1
        busy(1)
        assert before.wire(8) == after.wire(8)
        assert before.header() == after.header()
        selected(P.SET, 1, 1)
        for axis in (1, 2, 3):
            assert after.send(axis, -2 * axis) == 1
        busy(0)
        wire = after.wire(8)
        assert wire[:4] == before.cpu.uc.mem_read(before.FROZEN, 4)
        assert wire[4:] == pack("<hh", 6, -12)
        assert after.send(3, 6) == 1
        assert after.input(8, 1) == 1
        assert after.send(6, 12) == 1
        after_header = after.header()
        for state in (4, 6):
            assert after.wire(state) == wire
            assert after.header() == after_header
        assert after.wire(8)[4:] == pack("<hh", 3, 6)
        assert after.wire(8)[4:] == pack("<hh", 6, 12)
        for x in (0, 2, 3):
            assert after.send(x, x) == 1
        from .pong_mouse_rf_checks import TX_PID, receive

        for endpoint in (before, after):
            receive(endpoint.cpu, (2, endpoint.cpu.byte(TX_PID) ^ 1, 0xA8))
        assert before.fast(4, immediate=True) == after.fast(4, immediate=True)
        assert after.xy() == (0, 0) and not patched.byte(FAST_STATUS)
        for x in (4, 5):
            assert after.send(x, x) == 1
        assert after.xy() == (5, 5) and after.xy() == (9, 9)
        selected(P.SET, 0, 0)
        selected(P.GET, 0)
        assert not patched.reg("primask") and not patched.reg("basepri")
    with Arm(candidate, layout=layout) as c:
        wired = pong_wired_phase._Replay(c)
        wired.setup(8)
        staging = bytes(range(8))
        c.uc.mem_write(WIRED_STAGING, staging)
        c.uc.mem_write(wired.XY, pack("<ii", -12, 11))
        c.uc.mem_write(q2.ACC_OWNER, b"\1")
        c.setreg("ipsr", EXCEPTION_END)
        wired.report(0)
        assert c.uc.mem_read(WIRED_STAGING, len(staging)) == staging
        assert c.uc.mem_read(wired.XY, 8) == pack("<ii", -12, 11)
        assert c.byte(q2.ACC_OWNER) == 1 and not wired.notifications
        c.uc.mem_write(q2.ACC_OWNER, b"\0")
        wired.motion(11, -12)
        assert not c.reg("primask") and not c.reg("basepri")
    return dict(result="PASS", operation=P.LIVE_DELTA, relative_type=2, queue_slots=q2.SLOTS,
                frozen_retries=[4, 6], protected_switch=True, protected_report_fallback=True,
                native_input=True, persistence="session")
