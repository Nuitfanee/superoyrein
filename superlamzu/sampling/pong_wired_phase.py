"""PONG direct Mouse USB phase control using native SOF, EP81 and report IRQ."""
from superlamzu.builds.common import assemble
from superlamzu.config import protocol as P
from superlamzu.delivery import pong_session
from superlamzu.platforms.thumb import absolute_jump, call, tail
from superlamzu.sampling import native_plock, wired_phase as W
from superlamzu.targets import pong_zero as T
from superlamzu.targets.pong_zero import MOUSE, MOUSE_WIRED_PHASE_SITES as SITES


STATE_OFFSET, STATE_SIZE = 64, W.SIZE
RETIRING = 14
NATIVE_8K = T.MOUSE_NATIVE_8K_US
USB, TIMER = 0x2F700000, T.MOUSE_TIMER
TRANSPORT, WIRED, MODE = T.MOUSE_TRANSPORT, 0x2300C9BD, 0x2300C9AD
HID_READY, TIMER_READY = 0x2300AC54, T.MOUSE_TIMER_READY
TICKS, DIVIDER = T.MOUSE_TICKS_PER_MS, T.MOUSE_REPORT_DIVIDER
USB_IRQ, TIMER_IRQ = 0x0E075C08, T.mouse_runtime(0x0E087810)
WIRELESS_REBUILD = T.MOUSE_QUEUE_REBUILD
SOF, IN_DONE, IN_PARTIAL = 0x0E075C98, 0x0E075FEC, 0x0E076014
REPORT, NATIVE_REPORT, BUS_STATE = 0x0E08782A, T.mouse_runtime(0x0E088A9C), 0x0E0706E2
REPORT_RETURN = T.mouse_runtime(0x0E087834)
_GUARDS = {
    **SITES,
    0x0E0676C8: bytes.fromhex("251a0023"),  # TIMER IRQ418 vector
    0x0E08781A: bytes.fromhex("1c4bd3f84021012a27d10024c3f84041"),  # native compare ack
    0x0E087890: bytes.fromhex("61b7002360b70023"),  # native report divider counter and limit
    0x0E06C0A4: bytes.fromhex("30b538b37d2826d0b0f57a7f25d8"),  # native period setter
    0x0E06C0FA: bytes.fromhex("7322dae7"),  # native 8K period
    0x0E06CB38: bytes.fromhex("40f2752300215843034a13181154192259709a70da7070477eb70023"),
    0x0E075C86: bytes.fromhex("0823019a20465361d2f80838029ac3f30d23"),  # DSTS SOF
    0x0E075D44: bytes.fromhex("1bf4802f15d02369d3f8ac6063681f69d7f810380393d7f81838"),
    0x0E075F00: bytes.fromhex("d3f80829039901ea020919f0010fc3f8089913d0"),  # masked IN XFRC
    0x0E075FDA: bytes.fromhex("0aeb8503d3f8b4120c30079208f064fc079a"),  # remaining update
    0x0E07FACA: bytes.fromhex("06f11003d3e8af3fdb0736d5"),  # native HID READY test
    0x0E085468: bytes.fromhex("44ac0023"),  # mouse HID runtime data
    0x0E085EDC: bytes.fromhex("0000702f"),  # DWC2 register base
    0x0E088228: bytes.fromhex("f8b50346084699b1eff31185602282f31288"),  # native wired ring pop
    0x0E08C23F: bytes.fromhex("0904000001030102000921110100012200000705810308000107058103080001"),
    0x0E08C6BC: bytes.fromhex("095c070e"),  # DWC2 IRQ callback
}
_HOOKS = {"sof": SOF, "in_done": IN_DONE, "report": REPORT, "bus_state": BUS_STATE}


def _jump(address, entry):
    runtime = T.mouse_runtime(address)
    if runtime != address:
        return absolute_jump(entry, runtime, len(SITES[address]))
    return assemble(f"b.w #{entry:#x}", address) + b"\x00\xbf" * ((len(SITES[address]) - 4) // 2)


def _call(address):
    return call(address, target=MOUSE)


def _tail(address):
    return tail(address, target=MOUSE)


def _code(builder, name, lines):
    return builder.code("pong_wired_phase_" + name, [*lines, ".ltorg"])


def _state(reg):
    return [*pong_session.lookup(reg), "it ne", f"addne.w {reg},{reg},#{STATE_OFFSET}"]


def _primask(reg, restore=False):
    # Keystone uses ARM-A register names even when emitting Thumb.
    return f".hword 0xf38{reg:x},0x8810" if restore else f".hword 0xf3ef,0x8{reg:x}10"


def _gate():
    # r0 = stock CC0 or reason 3/4/5; r1 = speed/rate signature; r2 = USB interval.
    return [
        f"ldr r1,={TRANSPORT:#x}", "ldrb r0,[r1]", "cbnz r0,link",
        f"ldr r1,={WIRED:#x}", "ldrb r0,[r1]", "cbz r0,link",
        f"ldr r1,={MODE:#x}", "ldrb r0,[r1]", "cmp r0,#2", "bne link",
        f"ldr r1,={HID_READY:#x}", "ldr r0,[r1]", "lsls r0,#31", "bpl link",
        f"ldr r1,={USB + 0x920:#x}", "ldr r0,[r1]", "tst r0,#0x8000", "beq link",
        f"ldr r1,={USB + 0x808:#x}", "ldr r1,[r1]", "lsls r0,r1,#31", "bne link",
        "ubfx r3,r1,#1,#2", "cmp r3,#2", "beq rate",
        f"ldr r1,={TIMER_READY:#x}", "ldrb r0,[r1]", "cbz r0,clock",
        f"ldr r1,={TIMER + 0x200:#x}", "ldr r0,[r1]", "cmp r0,#1", "bne clock",
        f"ldr r1,={DIVIDER:#x}", "ldrb r0,[r1]", "cmp r0,#1", "bne rate",
        f"ldr r1,={TICKS:#x}", "ldrb r0,[r1]", "cmp r0,#1", "beq valid",
        "cbnz r3,rate", "cmp r0,#2", "beq valid", "cmp r0,#4", "beq valid",
        "cmp r0,#8", "bne rate", "valid:", "orr r1,r3,r0,lsl #2",
        "movw r2,#1000", ".hword 0xfbb2,0xf0f0",  # UDIV r0,r2,r0
        "cmp r0,#125", "it eq", f"moveq r0,#{NATIVE_8K}",
        "cmp r3,#0", "it eq", "moveq r2,#125", "bx lr",
        "link:", "movs r0,#3", "bx lr", "rate:", "movs r0,#4", "bx lr",
        "clock:", "movs r0,#5", "bx lr",
    ]


def _completed(gate):
    return [
        "ldrh r3,[r2,#16]", "cbz r3,complete", *_tail(IN_PARTIAL),
        "complete:", "push.w {r0-r5,r12,lr}", "mrs r5,apsr", "ldr r0,[sp,#20]",
        "cmp r0,#1", "bne native", *_state("r4"), "beq native",
        f"ldrb r0,[r4,#{W.WANT}]", "cbnz r0,native", f"ldrb r0,[r4,#{RETIRING}]", "cbnz r0,native",
        *_call(gate),
        "cmp r0,#5", "bls native", "movs r3,#16", f"strb r3,[r4,#{W.RECENT}]",
        "native:", "msr apsr_nzcvq,r5", "pop.w {r0-r5,r12,lr}", *_tail(IN_DONE + 4),
    ]


def _sof(gate, capture):
    return [
        "strh.w r3,[r2,#0x368]", "push.w {r0-r12,lr}", "mrs r10,apsr",
        *_state("r4"), "beq.w native",
        f"ldrb r0,[r4,#{W.WANT}]", "cmp r0,#0", "bne.w native", "mov r7,r3",
        _primask(9), "cpsid i", f"ldrb r0,[r4,#{RETIRING}]", "cmp r0,#0", "bne.w unlock",
        *_call(gate), "cmp r0,#5", "bls.w invalid",
        "mov r5,r0", "mov r8,r2", f"ldrb r0,[r4,#{W.SIGNATURE}]",
        f"strb r1,[r4,#{W.SIGNATURE}]", "cmp r0,r1", "beq same", "cmp r0,#0",
        "itt ne", "movne r2,#0", f"strbne r2,[r4,#{W.RECENT}]",
        f"strh r7,[r4,#{W.LAST}]", "b.w wait",
        "same:", f"ldrh r0,[r4,#{W.LAST}]", f"strh r7,[r4,#{W.LAST}]",
        # DSTS wraps at 11 bits for FS and 14 for HS; preserve the native cache.
        "adds r0,#1", "eors r0,r7", "cmp r8,#125", "ite eq",
        "lsleq r0,r0,#18", "lslne r0,r0,#21", "cmp r0,#0", "bne.w gap",
        f"ldrb r0,[r4,#{W.RECENT}]", "cmp r0,#0", "beq.w wait", "subs r0,#1",
        f"strb r0,[r4,#{W.RECENT}]", f"ldr r6,={TIMER:#x}", "ldr.w r0,[r6,#0x540]",
        "cmp r0,r5", "beq hwok", f"ldrh r1,[r4,#{W.OWN}]", "cmp r0,r1", "bne clock",
        f"ldrh r1,[r4,#{W.BASE}]", "cmp r1,r5", "bne clock",
        "hwok:", "mov r0,r6", "movs r1,#3", "movs r2,#0", *_call(capture),
        "add r1,r5,#2", f"cmp r5,#{NATIVE_8K}", "it eq", "moveq r1,#127",
        "cmp r0,r1", "bhi clock",
        *W.wired_lines(NATIVE_8K),
        f"strb r1,[r4,#{W.STEP}]", f"strh r5,[r4,#{W.NOM}]", "movs r0,#2",
        f"strb r0,[r4,#{W.LEASE}]", "b publish",
        "gap:", "movs r0,#0", f"strb r0,[r4,#{W.RECENT}]",
        "wait:", "movs r0,#1", "b idle", "clock:", "movs r0,#5", "b idle",
        "invalid:", "movs r1,#0", f"strh r1,[r4,#{W.SIGNATURE}]",
        "idle:", "movs r1,#0", f"strh r1,[r4,#{W.LEASE}]", f"strb r1,[r4,#{W.STREAK}]",
        "publish:", f"strb r0,[r4,#{W.REASON}]", "unlock:", _primask(9, True),
        "native:", "msr apsr_nzcvq,r10", "pop.w {r0-r12,lr}", *_tail(SOF + 4),
    ]


def _apply(gate, capture):
    return [
        "push {r4-r7,lr}", "sub sp,#4", "mov r4,r1", _primask(7), "cpsid i",
        f"ldrb r0,[r4,#{W.LEASE}]", "cbz r0,check", "subs r0,#1", f"strb r0,[r4,#{W.LEASE}]",
        "cbnz r0,check", "movs r0,#0", f"str r0,[r4,#{W.SIGNATURE}]",
        f"strb r0,[r4,#{W.STREAK}]", f"ldrb r0,[r4,#{W.WANT}]", "eor r0,r0,#1", f"strb r0,[r4,#{W.REASON}]",
        "check:", f"ldrsb r6,[r4,#{W.STEP}]", f"ldrh r5,[r4,#{W.OWN}]",
        "orrs r0,r5,r6", "beq.w out", "movs r0,#0", f"strb r0,[r4,#{W.STEP}]",
        f"ldr r0,={TIMER_READY:#x}", "ldrb r0,[r0]", "cbz r0,abandon",
        f"ldr r3,={TIMER:#x}", "ldr.w r0,[r3,#0x200]", "cmp r0,#1", "bne abandon",
        "ldr.w r0,[r3,#0x540]", "cbz r5,initial", "cmp r0,r5", "bne abandon",
        f"ldrh r5,[r4,#{W.BASE}]", "b checked", "initial:", f"ldrh r5,[r4,#{W.NOM}]",
        "cmp r5,r0", "bne abandon", "checked:", "cbz r6,safe", *_call(gate),
        "cmp r0,r5", "it ne", "movne r6,#0",
        "safe:", f"ldr r0,={TIMER:#x}", "movs r1,#3", "movs r2,#0", *_call(capture),
        # Only the acknowledging IRQ may move CC0; defer when too late or another event arrived.
        "adds r0,#12", "cmp r0,r5", "bhs out", "adds r6,r5,r6",
        f"ldr r3,={TIMER:#x}", "ldr.w r0,[r3,#0x140]", "cbnz r0,out",
        "str.w r6,[r3,#0x540]", "mov r0,r3", "movs r1,#3", "movs r2,#0",
        *_call(capture), "movw r1,#65535", "cmp r0,r1", "beq record",
        "cmp r0,r6", "blo record", f"ldr r3,={TIMER:#x}", "ldr.w r1,[r3,#0x140]",
        "cbnz r1,record", "add r6,r0,#12", "str.w r6,[r3,#0x540]",
        "record:", "mov r0,r6", "cmp r6,r5", "it eq", "moveq r0,#0",
        f"strh r5,[r4,#{W.BASE}]", f"strh r0,[r4,#{W.OWN}]", "cbnz r0,out", "b retired",
        "abandon:", "movs r0,#0", f"strh r0,[r4,#{W.OWN}]",
        "retired:", f"strb r0,[r4,#{RETIRING}]",
        "out:", _primask(7, True), "add sp,#4", "pop {r4-r7,pc}",
    ]


def _retire():
    # r0 is the shared session. Keep just the internal receipt necessary for
    # the acknowledging IRQ to release CC0 without stealing a wireless owner.
    return [
        "cbz r0,done", f"adds r0,#{STATE_OFFSET}", _primask(3), "cpsid i",
        "movs r1,#0", f"strh r1,[r0,#{W.LAST}]", f"str r1,[r0,#{W.SIGNATURE}]", f"strh r1,[r0,#{W.NOM}]",
        f"ldrb r2,[r0,#{W.WANT}]", "eor r2,#1", f"strb r2,[r0,#{W.REASON}]",
        f"ldrh r2,[r0,#{W.OWN}]", "cmp r2,#0", "ite eq", f"strheq r1,[r0,#{W.BASE}]", "movne r1,#1",
        f"strb r1,[r0,#{RETIRING}]", _primask(3, True), "done:", "bx lr",
    ]


def install(builder):
    """Install role-local USB and report hooks after the shared session."""
    if (builder.target.model, builder.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG wired phase requires the PONG Mouse APP")
    if getattr(builder, "session", {}).get("bytes", 0) < STATE_OFFSET + STATE_SIZE:
        raise ValueError("PONG wired phase requires its own 16-byte session region")
    for site, raw in _GUARDS.items():
        if any(builder.image.mem.get(site + i) != byte for i, byte in enumerate(raw)):
            raise ValueError(f"PONG wired phase source preimage changed at {site:#x}")
    gate = _code(builder, "gate", _gate())
    capture = _code(builder, "capture", native_plock._capture_lines())
    apply = _code(builder, "apply", _apply(gate, capture))
    entries = dict(
        gate=gate, operation=P.WIRED_PHASE, version=P.WIRED_PHASE_VERSION,
        state_offset=STATE_OFFSET, state_size=STATE_SIZE, ensure=builder.session["ensure"],
        retire=_code(builder, "retire", _retire()),
        sof=_code(builder, "sof", _sof(gate, capture)),
        in_done=_code(builder, "in_done", _completed(gate)),
        report=_code(builder, "report", [
            "push {r4,lr}", f"ldr.w lr,={NATIVE_REPORT | 1:#x}", "blx lr",
            "push.w {r0-r3,r12,lr}", "mrs r4,apsr", *_state("r1"), "beq out",
            f"ldrh r2,[r1,#{W.LEASE}]", "cbnz r2,apply", f"ldrh r2,[r1,#{W.OWN}]",
            "cbz r2,out", "apply:", *_call(apply), "out:", "msr apsr_nzcvq,r4",
            "pop.w {r0-r3,r12,lr}", "pop.w {r4,lr}",
            f"ldr r2,={TICKS + 1:#x}", f"ldr r1,={TICKS:#x}", "ldrb r3,[r2]",
            f"ldr.w pc,={REPORT_RETURN | 1:#x}",
        ]),
        bus_state=_code(builder, "bus_state", [
            "push.w {r0-r2,r12}", "mrs r2,apsr", _primask(12), "cpsid i", "strb r4,[r7]",
            *_state("r1"), "beq native", "movs r0,#0", f"str r0,[r1,#{W.SIGNATURE}]",
            f"ldrb r0,[r1,#{W.WANT}]", "cbnz r0,native", "cmp r4,#2", "ite eq",
            "moveq r0,#1", "movne r0,#3", f"strb r0,[r1,#{W.REASON}]",
            "native:", "msr apsr_nzcvq,r2", _primask(12, True), "pop.w {r0-r2,r12}",
            "pop.w {r4-r8,pc}",
        ]),
    )
    for name, address in _HOOKS.items():
        builder.patch(address, SITES[address], _jump(address, entries[name]),
                      "PONG wired phase: " + name.replace("_", " "))
    return entries


def command_lines(entries):
    """Append op20 to PONG's existing SLZ1 dispatch; WANT stores the OFF bit."""
    return [
        "wired_phase:", "ldrb r0,[r4,#5]", f"cmp r0,#{P.GET}", "beq wired_scope",
        f"cmp r0,#{P.SET}", "bne.w legacy", "wired_scope:", "ldrb r1,[r4,#6]",
        "cmp r1,#0", "bne.w bad", f"cmp r0,#{P.GET}", "beq wired_get",
        "cmp r3,#3", "bne.w bad",
        "ldrb r2,[r4,#8]", "cmp r2,#1", "bhi.w bad", *_state("r1"), "beq.w bad",
        _primask(12), "cpsid i", "eor r0,r2,#1", f"strb r0,[r1,#{W.WANT}]",
        f"strb r2,[r1,#{W.REASON}]", "movs r0,#0", f"str r0,[r1,#{W.SIGNATURE}]",
        _primask(12, True), "b wired_reply",
        "wired_get:", "cmp r3,#2", "bne.w bad", "wired_reply:",
        _primask(12), "cpsid i", *_state("r1"), "beq wired_no_state",
        f"ldrb r0,[r1,#{W.WANT}]", "eor r0,r0,#1", "strb r0,[r4,#9]",
        "movs r3,#0", "strb r3,[r4,#11]", f"ldrb r2,[r1,#{RETIRING}]", "cbnz r2,wired_reason",
        f"ldrh r2,[r1,#{W.OWN}]", "cbz r2,wired_reason",
        f"ldr r3,={TIMER_READY:#x}", "ldrb r3,[r3]", "cbz r3,wired_reason",
        f"ldr r3,={TIMER + 0x200:#x}", "ldr r3,[r3]", "cmp r3,#1", "bne wired_reason",
        f"ldr r3,={TIMER + 0x540:#x}", "ldr r3,[r3]", "cmp r2,r3", "bne wired_reason",
        "movs r3,#1", "strb r3,[r4,#11]",
        "wired_reason:", "cbz r0,wired_off", f"ldrb r3,[r1,#{W.REASON}]",
        "cmp r3,#0", "it eq", "moveq r3,#1", "strb r3,[r4,#10]",
        "push.w {r2,r12}", *_call(entries["gate"]), "pop.w {r2,r12}",
        "cmp r0,#5", "it ls", "strbls r0,[r4,#10]", "b wired_done",
        "wired_no_state:", "movs r0,#1", "strb r0,[r4,#9]", "movs r0,#5",
        "strb r0,[r4,#10]", "movs r0,#0", "strb r0,[r4,#11]", "b wired_done",
        "wired_off:", "strb r0,[r4,#10]",
        "wired_done:", _primask(12, True), f"movs r0,#{P.WIRED_PHASE_VERSION}",
        "strb r0,[r4,#8]", "movs r0,#6", "strb r0,[r4,#3]", "pop {r0-r4,pc}",
    ]


class _Replay:
    unified = False
    """Feed DWC2 registers/buffers and the Timer model into original IRQ entries."""
    DEV = 0x0E085480
    TIMER_START, TIMER_STOP, PERIOD = T.MOUSE_TIMER_START, T.MOUSE_TIMER_STOP, 0x0E06C0A4
    USB_STATE = 0x0E070680
    TX_RING, TX_INIT, TX_POP = 1, 0x0E06CB38, T.mouse_runtime(0x0E088228)
    TX_SIGNAL, NOTIFY = 0x230077D4, T.mouse_runtime(0x0E08B1D4)
    MOTION, XY = 0x2300A994, 0x2300A98C
    ENDPOINT, BUFFER = 0x23028000, 0x23028100

    def __init__(self, cpu):
        from superlamzu.sampling.native_plock_checks import Timeline
        from superlamzu.sensors.pong_policy import _FeatureReplay

        self.cpu = cpu
        for address, size in ((USB, 0x3000), (TIMER, 0x1000), (0xE000E000, 0x1000)):
            if not any(start <= address <= end for start, end, _ in cpu.uc.mem_regions()):
                cpu.uc.mem_map(address, size)
        self.feature = _FeatureReplay(cpu)
        self.notifications = 0
        cpu.stub(self.NOTIFY, effect=self._notify)
        self.model = Timeline(cpu, TIMER)
        self.dev = cpu.u32(self.DEV + 16)
        self.ctx = cpu.u32(self.dev + 0xAC)
        self.state = 0

    def _notify(self, cpu):
        if cpu.reg("r0") == self.TX_SIGNAL:
            self.notifications += 1
        else:
            self.feature.notify(cpu)

    def call_until(self, entry, end, *args):
        self.cpu.ends.add(end)
        try:
            self.cpu.run(entry, *args)
            assert self.cpu.reg("pc") == end
        finally:
            self.cpu.ends.remove(end)

    def byte(self, address, value):
        self.cpu.uc.mem_write(address, bytes((value,)))

    def packet(self, command, payload):
        return self.feature.exchange(command, payload)

    def request(self, command=P.GET, *args):
        if self.unified and command == P.SET:
            raw = self.packet(command, (0, P.SYNC, 1, *args))
            assert raw[0] == 0xA1 and P.decode_sync(raw[6:14])["enabled"] == bool(args[0])
            return self.request()
        raw = self.packet(command, (0, P.WIRED_PHASE, *args))
        assert raw[:6] == bytes((0xA1, 0, 0, 6, P.GROUP, command))
        return P.decode_wired_phase(raw[6:12])

    def period(self, us):
        c = self.cpu
        c.run(self.PERIOD, us)
        # Unicorn leaves part of the stock ITET in xPSR after a synthetic
        # return from this leaf; the next independent event starts outside IT.
        c.setreg("xpsr", c.reg("xpsr") & ~0x0600FC00)

    def setup(self, rate=1, speed=0):
        c, m = self.cpu, self.model
        if self.state:
            c.uc.mem_write(self.state, bytes(W.SIZE))
        for addr, val in ((TRANSPORT, 0), (WIRED, 1), (MODE, 2), (DIVIDER, 1)):
            self.byte(addr, val)
        c.put32(HID_READY, 1)
        c.put32(USB + 0x920, 0x8000)
        c.put32(USB + 0x808, speed << 1)
        c.put32(TIMER + 0x140, 0)
        c.put32(self.MOTION, 0)
        m.now = m.origin = m.count = 0
        m.fired = None
        m.lag = 0
        m.fail.clear()
        m.pending.clear()
        c.run(self.TX_INIT, self.TX_RING)
        c.run(self.TIMER_START)
        self.period(1000 // rate)
        assert c.byte(TIMER_READY) == 1 and c.byte(TICKS) == rate
        assert c.u32(TIMER + 0x540) == (NATIVE_8K if rate == 8 else 1000 // rate)
        m.tasks.clear()
        m.reads.clear()
        m.writes.clear()

    def sof(self, frame, speed=0, *, suspend=False):
        c = self.cpu
        c.put32(USB + 0x14, 8)
        c.put32(USB + 0x18, 8)
        c.put32(USB + 0x808, (frame & 0x3FFF) << 8 | speed << 1 | suspend)
        self.call_until(USB_IRQ, SOF + 4, self.DEV)
        assert c.u32(USB + 0x14) == 8 and c.u32(self.ctx + 0x368) & 0xFFFF == frame & 0x3FFF
        assert c.reg("r0") == self.DEV and c.reg("r2") == self.ctx

    def complete(self, remaining=0, endpoint=1, *, mask=1):
        c = self.cpu
        flags = USB + 0x908 + 32 * endpoint
        c.put32(USB + 0x14, 0x40000)
        c.put32(USB + 0x18, 0x40000)
        c.put32(USB + 0x810, mask)
        c.put32(USB + 0x818, 1 << endpoint)
        c.put32(flags, 1)
        c.put32(self.dev + 4 * (16 + endpoint), self.ENDPOINT)
        c.put32(self.ENDPOINT, self.BUFFER)
        c.put32(self.BUFFER, 0)
        c.put32(self.BUFFER + 12, self.BUFFER + 0x80)
        c.put32(self.BUFFER + 16, remaining + 8)
        c.put32(self.ctx + 0x2B4 + endpoint * 4, 8)
        end = 0x0E075F3C if not mask else IN_PARTIAL if remaining else IN_DONE + 4
        self.call_until(USB_IRQ, end, self.DEV)
        assert c.u32(flags) == mask and c.u32(self.BUFFER + 16) == remaining + (0 if mask else 8)
        assert c.u32(self.BUFFER + 12) == self.BUFFER + (0x88 if mask else 0x80)

    def report(self, late=None, *, ack=1):
        c = self.cpu
        if late is not None:
            self.model.count = late
        c.put32(TIMER + 0x140, ack)
        self.call_until(TIMER_IRQ, REPORT_RETURN if ack else T.mouse_runtime(0x0E087874))
        assert not c.u32(TIMER + 0x140)

    def motion(self, x, y):
        import struct

        c = self.cpu
        c.put32(self.MOTION, 2)
        c.uc.mem_write(self.XY, struct.pack("<ii", y, x))
        before = self.notifications
        self.report()
        assert self.notifications == before + 1
        c.put32(self.BUFFER, 0)
        assert c.run(self.TX_POP, self.TX_RING, self.BUFFER) == 1
        raw = bytes(c.uc.mem_read(self.BUFFER, 18))
        assert raw == struct.pack("<BxBxxxhh6xBx", 16, 3, x, y, 10)
        assert c.u32(self.XY) == c.u32(self.XY + 4) == 0
        return raw[4:12]

    def bus_state(self, event, mode):
        c = self.cpu
        # These native helpers post power/transport work outside the USB state transition.
        for service in (0x0E06BB98, 0x0E06BBD4, 0x0E06C20C, 0x0E06DDA0, 0x0E06DE0C, 0x0E06DE64):
            c.stub(service)
        self.byte(self.BUFFER, event)
        c.run(self.USB_STATE, self.DEV, self.BUFFER)
        assert c.byte(MODE) == mode

    def off_during_report(self):
        from superlamzu.sensors import pong_policy as policy

        c = self.cpu
        body = policy._packet(P.SET, (0, P.SYNC, 1, 0) if self.unified else (0, P.WIRED_PHASE, 0))
        assert self.feature.receive(body) == 0 and self.feature.notified == 1
        self.model.count = 0
        c.put32(TIMER + 0x140, 1)

        def finish(cpu):
            assert cpu.reg("primask") == 0
            cpu.setreg("lr", cpu.stop | 1)

        exits = (policy.CONFIG_RELEASED, REPORT_RETURN)
        for exit_ in exits:
            c.stub(exit_, effect=finish)
        try:
            assert c.preempt((policy.CONFIG_WORKER, ()), (TIMER_IRQ, ()), policy.COMMAND_CALL + 4)
        finally:
            for exit_ in exits:
                del c.stubs[exit_]
        assert not self.feature.notified and not self.feature.locked and c.u32(TIMER + 0x140) == 0
        reply = self.feature.usb_reply()
        state = P.decode_sync(reply[6:14]) if self.unified else P.decode_wired_phase(reply[6:12])
        assert reply[0] == 0xA1 and state["state"] == "off"


def _warm_rebuild(r, track):
    from superlamzu.targets.pong_zero import MOUSE_SESSION_POINTER

    c, m = r.cpu, r.model
    cc0, event0 = TIMER + 0x540, TIMER + 0x140

    def owned():
        return int.from_bytes(c.uc.mem_read(r.state + W.OWN, 2), "little")

    def writes():
        return [value for offset, value in m.writes if offset == 0x540]

    def rebuild():
        before = bytes(c.uc.mem_read(MOUSE_SESSION_POINTER, 3))
        assert before != bytes(3)
        m.writes.clear()
        m.tasks.clear()
        c.setreg("basepri", 0x60)
        c.run(WIRELESS_REBUILD)
        assert c.reg("basepri") == 0x60 and not c.reg("primask")
        c.setreg("basepri", 0)
        assert bytes(c.uc.mem_read(MOUSE_SESSION_POINTER, 3)) == before
        assert c.uc.mem_read(r.state + W.LAST, 8) == bytes(8)
        assert not m.writes

    track()
    assert c.byte(r.state + W.STEP) and not owned()
    rebuild()
    r.report(0)
    assert not owned() and not writes() and c.u32(cc0) == NATIVE_8K
    assert r.request()["state"] == "waiting-stream"

    for off in (False, True):
        track()
        r.report(0)
        assert c.u32(cc0) == owned() == 125 and r.request()["corrected_period"]
        if off:
            assert r.request(P.SET, 0)["state"] == "off"
        c.put32(event0, 1)
        rebuild()
        assert c.u32(event0) == 1 and c.u32(cc0) == owned() == 125 and c.byte(r.state + RETIRING) == 1
        status = r.request()
        assert status["requested"] != off and not status["active"] and not status["corrected_period"]
        assert status["state"] == ("off" if off else "waiting-stream")
        # A late original compare cannot safely restore. Old EP81/SOF
        # traffic must not replace the pending restore with a new trim.
        r.report(113)
        r.complete()
        r.sof(1)
        r.sof(2)
        assert c.u32(cc0) == owned() == 125 and not writes() and not c.byte(r.state + W.RECENT)
        r.report(0)
        assert c.u32(cc0) == NATIVE_8K and writes() == [NATIVE_8K]
        assert not owned() and not c.byte(r.state + RETIRING)
        assert not set(m.tasks) & {0, 4, 12}
        r.sof(3)
        r.sof(4)
        assert not r.request()["active"] and not c.byte(r.state + W.STEP)
        r.complete()
        m.count = W.LEAD - (125 - NATIVE_8K)
        r.sof(5)
        assert r.request()["active"] != off
        r.report(0)
        assert c.u32(cc0) == (NATIVE_8K if off else 125)

    track()
    r.report(0)
    rebuild()
    assert c.byte(r.state + RETIRING)
    r.period(250)  # The native setter is a different owner.
    m.writes.clear()
    r.report(0)
    assert not owned() and not c.byte(r.state + RETIRING)
    assert c.u32(cc0) == 250 and not writes() and r.request()["requested"]
    return 4


def verify(candidate, original, *, metadata):
    """Verify an exported Mouse candidate, including the existing SLZ1 ingress."""
    from unicorn import UC_HOOK_MEM_WRITE

    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors import pong_policy as policy
    from superlamzu.targets.pong_zero import MOUSE_HEAP_INIT

    if not __debug__:
        raise RuntimeError("PONG wired phase verification requires Python without -O")
    if tuple(metadata[name] for name in ("operation", "version", "state_offset", "state_size")) != (
            P.WIRED_PHASE, P.WIRED_PHASE_VERSION, STATE_OFFSET, STATE_SIZE):
        raise ValueError("PONG wired phase replay requires the installed feature metadata")
    for name in ("gate", "ensure", "retire", *_HOOKS):
        entry = metadata[name]
        if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
            raise ValueError("PONG wired phase entry is outside the APP tail")
    for name, address in _HOOKS.items():
        raw = SITES[address]
        if original.get(address, len(raw)) != raw or candidate.get(address, len(raw)) != _jump(address, metadata[name]):
            raise ValueError(f"PONG wired phase replay requires the recorded hook at {address:#x}")
    for address, raw in _GUARDS.items():
        if original.get(address, len(raw)) != raw:
            raise ValueError(f"PONG wired phase replay requires the stock source at {address:#x}")
    policy._verify_hooks(candidate, original, policy._slz1_hooks(metadata))

    from superlamzu.delivery.sync_checks import wired_trials, wired_pairs
    traces, gate_cases, reports = [], 0, []
    with Arm(candidate, layout=policy.replay_layout()) as c:
        r = _Replay(c)
        r.unified = "sync" in metadata
        r.setup(8)
        r.sof(0)
        r.complete()
        r.sof(1)
        r.report()
        assert r.request()["state"] == "timer" and c.u32(TIMER + 0x540) == NATIVE_8K
        assert r.packet(P.SET, (0, P.WIRED_PHASE, 0))[0] == 0xA2
        c.run(WIRELESS_REBUILD)
        assert r.request()["state"] == "timer" and c.u32(TIMER + 0x540) == NATIVE_8K
        assert c.run(MOUSE_HEAP_INIT) == 0
        r.state = c.run(metadata["ensure"]) + STATE_OFFSET
        initial = bytes([int(r.unified)]) + bytes(W.SIZE-1)
        assert r.state > STATE_OFFSET and bytes(c.uc.mem_read(r.state, W.SIZE)) == initial
        if r.unified:
            for enabled in (0, 1, 1):
                r.request(P.SET, enabled)
                state = P.decode_sync(r.packet(P.GET, (0, P.SYNC, 1))[6:14])
                assert state["enabled"] == bool(enabled)

        modes = ((1, 1), (1, 0), (2, 0), (4, 0), (8, 0))
        for enabled in (False, True):
            for rate, speed in modes:
                period, interval = 1000 // rate, 1000 if speed else 125
                base = NATIVE_8K if rate == 8 else period
                for start in (1, 42, interval - 4):
                    r.setup(rate, speed)
                    reply = r.request()
                    assert reply["requested"] and reply["state"] == "waiting-stream"
                    if not enabled:
                        assert not r.request(P.SET, 0)["requested"]
                    frame = wrap = 0x7FF if speed else 0x3FFF
                    when = start
                    for i in range((85 if rate == 8 else 64) * period // interval):
                        while r.model.origin + c.u32(TIMER + 0x540) <= when:
                            r.model.advance(r.model.origin + c.u32(TIMER + 0x540))
                            r.report()
                        r.model.advance(when)
                        if i % (period // interval) == 0:
                            r.complete()
                        r.sof(frame, speed)
                        frame = (frame + 1) & wrap
                        when += interval
                    phase = r.model.count % interval
                    error = abs((phase - W.LEAD + interval // 2) % interval - interval // 2)
                    writes = [value for offset, value in r.model.writes if offset == 0x540]
                    assert (error <= W.MAX_STEP if enabled else phase == r.model.now % base % interval)
                    assert r.request()["active"] == enabled and bool(writes) == enabled
                    if r.unified:
                        status = P.decode_sync(r.packet(P.GET, (0, P.SYNC, 1))[6:14])
                        assert status["state"] == ("locked" if enabled else "off"), status
                    assert all(abs(value - period) <= W.MAX_STEP for value in writes)
                    assert set(r.model.tasks) <= {0x4C}
                    if enabled and rate == 8:
                        assert c.u32(TIMER + 0x540) == 125
                        assert all(b - a == 125 for a, b in zip(r.model.reads[-20:], r.model.reads[-19:]))
                    elif rate == 8:
                        assert len(r.model.reads) == r.model.now // base
                    else:
                        assert 63 <= len(r.model.reads) <= 65
                    for trial in wired_trials(rate, interval, start, enabled, r.model.reads, base):
                        payload = r.motion(rate, -rate)
                        r.complete()
                        reports.append(dict(trial, report=payload.hex()))
                    traces.append(dict(rate_khz=rate, interval_us=interval, initial_us=start,
                                       phase_us=phase, error_us=error, enabled=enabled))

        r.setup()
        for remaining, endpoint, mask in ((3, 1, 1), (0, 2, 1), (0, 1, 0)):
            r.complete(remaining, endpoint, mask=mask)
            assert not c.byte(r.state + W.RECENT)
            gate_cases += 1
        r.sof(0)
        r.sof(1)
        assert not r.request()["active"]
        r.complete()
        r.sof(2)
        assert r.request()["active"]
        r.sof(2)
        r.sof(12)
        r.sof(13)
        assert not r.request()["active"] and not c.byte(r.state + W.RECENT)

        def track():
            r.setup(8)
            r.sof(0x3FFF)
            r.complete()
            r.model.count = W.LEAD - (125 - NATIVE_8K)
            r.sof(0)
            assert r.request()["active"] and c.byte(r.state + W.STEP)

        for drop, expected, restored in (
                (lambda: r.request(P.SET, 0), "off", NATIVE_8K),
                (lambda: r.sof(2), "waiting-stream", NATIVE_8K),
                (lambda: r.sof(1, suspend=True), "transport", NATIVE_8K),
                (lambda: r.byte(TRANSPORT, 1), "transport", NATIVE_8K),
                (lambda: r.bus_state(4, 1), "transport", NATIVE_8K),
                (lambda: c.put32(HID_READY, 0), "transport", NATIVE_8K),
                (lambda: c.put32(USB + 0x920, 0), "transport", NATIVE_8K),
                (lambda: r.byte(DIVIDER, 2), "rate", NATIVE_8K),
                (lambda: r.period(250), "waiting-stream", 250),
                (lambda: c.put32(TIMER + 0x200, 2), "timer", 125),
                (lambda: c.run(r.TIMER_STOP), "timer", 0)):
            track()
            r.report(0)
            assert c.u32(TIMER + 0x540) == 125 and r.request()["corrected_period"]
            drop()
            r.sof(3, suspend=(expected == "transport" and c.u32(USB + 0x808) & 1 != 0))
            reply = r.request()
            assert reply["state"] == expected
            if restored == 0:
                assert not reply["corrected_period"], "native stop does not produce another compare IRQ"
            else:
                r.report(0)
            assert c.u32(TIMER + 0x540) == restored and not r.request()["corrected_period"]
            gate_cases += 1

        track()
        r.report(NATIVE_8K)
        assert c.u32(TIMER + 0x540) == NATIVE_8K and not r.request()["corrected_period"]
        track()
        r.model.fail.add(3)
        r.report(0)
        assert c.u32(TIMER + 0x540) == NATIVE_8K
        track()
        r.report(0, ack=0)
        assert c.u32(TIMER + 0x540) == NATIVE_8K
        gate_cases += 3
        track()
        r.report(0)
        r.request(P.SET, 0)
        r.model.fail.add(3)
        r.report(0)
        assert c.u32(TIMER + 0x540) == 125 and r.request()["corrected_period"]
        r.model.fail.clear()
        r.report(0)
        assert c.u32(TIMER + 0x540) == NATIVE_8K and not r.request()["corrected_period"]
        gate_cases += 1
        track()
        r.report(0)
        r.off_during_report()
        assert c.u32(TIMER + 0x540) == NATIVE_8K and not r.request()["corrected_period"]

        track()
        r.bus_state(4, 1)
        r.bus_state(5, 2)
        for frame in (1, 2):
            r.sof(frame)
        assert r.request()["state"] == "waiting-stream" and not c.byte(r.state + W.RECENT)
        r.complete()
        for frame in range(3, 19):
            r.sof(frame)
        assert r.request()["active"] and not c.byte(r.state + W.RECENT)
        r.sof(19)
        assert r.request()["state"] == "waiting-stream" and not c.byte(r.state + W.STEP)
        gate_cases += 2
        for pending in (False, True):
            track()

            def slip(uc, access, address, size, value, user):
                if value == 125:
                    r.model.count = 2 if pending else value + 1
                    if pending:
                        c.put32(TIMER + 0x140, 1)

            hook = c.add_hook(UC_HOOK_MEM_WRITE, slip, begin=TIMER + 0x540, end=TIMER + 0x540)
            try:
                c.put32(TIMER + 0x140, 1)
                r.model.count = 0
                r.call_until(TIMER_IRQ, REPORT_RETURN)
                assert c.u32(TIMER + 0x140) == int(pending)
                assert c.u32(TIMER + 0x540) == (125 if pending else r.model.count + 12)
            finally:
                c.uc.hook_del(hook)
                c._hooks.remove(hook)
            r.request(P.SET, 0)
            r.report(0)
            assert c.u32(TIMER + 0x540) == NATIVE_8K
            gate_cases += 1

        warm_rebuild_cases = _warm_rebuild(r, track)
        r.setup(8, 1)
        assert r.request()["state"] == "rate"
        r.sof(0, 1)
        r.complete()
        r.sof(1, 1)
        assert not c.byte(r.state + W.RECENT)
        for divider in (2, 4, 8):
            r.setup()
            r.byte(DIVIDER, divider)
            r.complete()
            r.sof(1)
            r.sof(2)
            r.report()
            assert r.request()["state"] == "rate" and not c.byte(r.state + W.STEP)
            assert c.u32(TIMER + 0x540) == 1000 and c.byte(DIVIDER) == divider
            assert not any(off == 0x540 for off, _ in r.model.writes)
            gate_cases += 1
        r.setup()
        assert r.request(P.SET, 0)["state"] == "off"
        before = bytes(c.uc.mem_read(r.state, W.SIZE))
        for command, payload in ((P.GET, (1, P.WIRED_PHASE)), (P.GET, (0, P.WIRED_PHASE, 0)),
                                 (P.SET, (0, P.WIRED_PHASE)), (P.SET, (0, P.WIRED_PHASE, 2)),
                                 (P.SET, (0, P.WIRED_PHASE, 1, 1))):
            assert r.packet(command, payload)[0] == 0xA2
            assert bytes(c.uc.mem_read(r.state, W.SIZE)) == before
        assert not c.reg("primask") and not c.reg("basepri")
    return dict(result="PASS", phase_ab=traces, gate_cases=gate_cases, warm_rebuild_cases=warm_rebuild_cases,
                invalid_commands=5, interleaves=1,
                native_reports=len(reports), wired_reports=wired_pairs(reports),
                target_lead_us=W.LEAD, max_adjustment_us=W.MAX_STEP,
                fallback_hz=[125, 250, 500],
                boundary="Native DWC2 SOF/EP81, TIMER IRQ and wired report queue; "
                         "motion, service, completion buffers and IN timing are injected.")
