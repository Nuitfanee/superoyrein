"""PONG wireless LOCK on the native 1 MHz timer and RF frame boundary."""

from types import SimpleNamespace

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as P
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms import native_clock as N, pong_clock
from superlamzu.platforms.thumb import absolute_jump, call, tail
from superlamzu.sampling import native_plock as core
from superlamzu.sampling.scheduler import LEAD as DEFAULT_LEAD, rf_dispatch
from superlamzu.targets import pong_zero as T

OFFSET, CONTROL, STATE_BYTES = 96, 112, 24
STATE_END = OFFSET + STATE_BYTES
SESSION_SIZE = STATE_END + 4
ON, IDLE, LEAD, LAST, OWNS, OWN_COMPARE = 2, 1, 4, 6, 12, 14
NATIVE, QUALIFY, STOPPING = 0, 1, 2  # A nonzero native period also requests qualification.
CAPS_FLAGS = P.F_LOCK | P.F_IDLE_TRACKING
DIVIDER = T.MOUSE_REPORT_DIVIDER
RF_LINK, RF_NATIVE, RF_DMA = 0x2300CE60, T.mouse_runtime(0x0E08A598), 0x2300CFA6
RF_KIND, RADIO_SHIFT = 0x2300CFEB, T.MOUSE_RADIO_SHIFT
RF_PUBLISHED_KIND = 0x2300CE4E
RF_PACKETPTR = 0x5302CED0
RADIO_TIMER, RADIO_BASE = 0x53028000, 0x2300B5EE
RADIO_EVENT, PERIOD = RADIO_TIMER + 0x158, 0x0E06C0A4
_GUARDS = {
    **T.MOUSE_PLOCK_SITES,
    0x0E0670E0: bytes.fromhex("b1480023"),
    0x0E08A6A4: bytes.fromhex("01b50020fff776ffbde8014085467047"),
    0x0E08A5BA: bytes.fromhex("314bd3f8582112b30022c3f85821fff722fd"),
    0x0E08A308: bytes.fromhex("a6cf0023"),
    0x0E08A258: bytes.fromhex("2d4a2e491370244a3b70107813700870"),
    0x0E089548: bytes.fromhex("00800253eeb50023"),
    PERIOD: bytes.fromhex("30b538b37d2826d0b0f57a7f25d8"),
    0x0E06C0FA: bytes.fromhex("7322dae7"),
    0x0E06E360: bytes.fromhex("64a90023c3c90023"),
    T.MOUSE_HFXO_OFF_CALL: T.MOUSE_CLOCK_SITES[T.MOUSE_HFXO_OFF_CALL],
}
_TARGET = SimpleNamespace(
    BASE=T.MOUSE.BASE, SPAN=T.MOUSE.SPAN, RADIO_QUEUE2=T.MOUSE_QUEUE2,
    SNAPSHOT_POINTER=T.MOUSE_SESSION_POINTER, ADV_RAM=T.MOUSE_SESSION_POINTER + 3,
    REPORT_TIMER=T.MOUSE_TIMER, REPORT_DIVIDER=DIVIDER, RADIO_STATE=RF_LINK,
)


def _call(address):
    return call(address, target=T.MOUSE)


def _tail(address):
    return tail(address, target=T.MOUSE)


def _code(builder, name, lines):
    return builder.code("pong_plock_" + name, [*core._wide(lines), ".ltorg"])


def _select(builder, apply, *, slot=False, eight=None):
    # CC1 is unused in the native single-compare layout. Keep a separate
    # compare receipt so teardown cannot overwrite a different timer owner.
    period_owner, keep_slot, retire_slot, forget_slot, lifecycle = ["bne forget"], [], [], [], []
    if slot:
        from . import pong_slot

        period_owner = [
            "beq period_owned", f"ldrh r1,[r4,#{pong_slot.OWNED}]", "cmp r1,#0", "beq forget",
            "cmp r0,r1", "bne forget", "subs r1,r0,r3", "adds r1,#2", "cmp r1,#4", "bhi forget",
            "period_owned:",
        ]
        keep_slot = [
            f"ldrh r0,[r4,#{pong_slot.OWNED}]", "cbz r0,normal_apply",
            "ldr.w r1,[r6,#0x544]", "cmp r0,r1", "bne normal_apply",
            f"ldrb r0,[r4,#{OFFSET + ON}]", "cmp r0,#1", "bne normal_apply",
            f"ldr r1,={DIVIDER:#x}", "ldrb r0,[r1]", "cmp r0,#1", "bne normal_apply",
            f"ldrh r0,[r4,#{OFFSET + LEAD}]", "cmp r0,#0", "it eq", f"moveq r0,#{DEFAULT_LEAD}",
            "subs r0,r3,r0", f"ldrh r1,[r4,#{OFFSET + OWN_COMPARE}]", "cmp r0,r1", "beq unlock",
            "normal_apply:",
        ]
        forget_slot = pong_slot.forget_lines("r4", "r0", slot_8k=eight is not None)
        retire_slot = [
            f"ldrh r0,[r4,#{pong_slot.OWNED}]", "cbz r0,legacy_apply", "movs r0,#0", *forget_slot,
            "legacy_apply:",
        ]
        if eight is not None:
            lifecycle = [f"ldrb r0,[r4,#{pong_slot.LAYOUT}]", "cmp r0,#1", "bne known_layout",
                         "mov r0,r4", "mov r1,r5", *_call(eight["lifecycle"]), "known_layout:"]
    return _code(builder, "select", [
        "push {r4-r7,lr}", "sub sp,#4", "mov r5,r0", *lookup("r4"), "beq out",
        ".hword 0xf3ef,0x8710", "cpsid i",
        *lifecycle,
        f"ldrb r2,[r4,#{CONTROL + core.FLAGS}]", f"ldrb r0,[r4,#{OFFSET + ON}]",
        "orrs r0,r2", "beq unlock", f"cmp r5,#{STOPPING}", "beq forget",
        f"ldr r0,={T.MOUSE_TIMER_READY:#x}", "ldrb r0,[r0]", "cmp r0,#1", "bne forget",
        f"ldr r6,={T.MOUSE_TIMER:#x}", "ldr.w r0,[r6,#0x200]",
        f"tst r2,#{core.SPLIT}", "beq fresh",
        "cmp r0,#2", "bne forget", f"ldrh r3,[r4,#{CONTROL + core.PERIOD}]",
        "ldr.w r0,[r6,#0x544]", "cmp r0,r3", *period_owner,
        f"ldrh r0,[r4,#{OFFSET + OWN_COMPARE}]", "ldr.w r1,[r6,#0x540]",
        "cmp r0,r1", "bne forget", "b qualify",
        "fresh:", "cmp r5,#0", "beq unlock", "cmp r0,#1", "bne unlock",
        "ldr.w r0,[r6,#0x544]", "cmp r0,#0", "bne unlock",
        "ldr.w r3,[r6,#0x540]", "cmp r3,#250", "beq qualify",
        "cmp.w r3,#500", "beq qualify", "cmp.w r3,#1000", "bne unlock",
        "qualify:", "cmp r5,#0", "beq native",
        f"ldr r1,={T.MOUSE_TRANSPORT:#x}", "ldrb r1,[r1]", "cmp r1,#1", "bne native",
        f"ldr r1,={T.MOUSE_HFXO_HELD:#x}", "ldrb r1,[r1]", "cmp r1,#1", "bne native",
        f"ldrb r1,[r4,#{pong_clock.READY}]", "cmp r1,#1", "bne native",
        f"ldrb r1,[r4,#{N.OFFSET + N.PHASE}]", f"cmp r1,#{N.HELD}", "bne native",
        f"ldrb r1,[r4,#{N.OFFSET + N.FLAGS}]", "and r1,r1,#15",
        f"cmp r1,#{N.INITIALIZED | N.WANTED}", "bne native",
        *keep_slot, "movs r1,#1", "b apply", "native:", "movs r1,#0",
        "apply:", *retire_slot, "mov r0,r3", "mov r2,#1", *_call(apply),
        f"ldrb r0,[r4,#{CONTROL + core.FLAGS}]", f"tst r0,#{core.SPLIT}", "beq restored",
        "ldr.w r0,[r6,#0x540]", f"strh r0,[r4,#{OFFSET + OWN_COMPARE}]", "b unlock",
        "restored:", f"ldrh r0,[r4,#{OFFSET + OWN_COMPARE}]", "cmp r0,#0", "beq unlock",
        "movs r0,#0", "str.w r0,[r6,#0x544]", "b forget",
        "forget:", "movs r0,#0", f"str r0,[r4,#{CONTROL}]", f"str r0,[r4,#{CONTROL + 4}]",
        f"str r0,[r4,#{OFFSET + OWNS}]", f"strh r0,[r4,#{OFFSET + LAST}]", *forget_slot,
        "unlock:", ".hword 0xf387,0x8810", "out:", "add sp,#4", "pop {r4-r7,pc}",
    ])


def _period(builder, select, *, slot_8k=False):
    check_layout, retire = [], []
    if slot_8k:
        from . import pong_slot

        check_layout = [f"ldrb r3,[r5,#{pong_slot.LAYOUT}]", "orrs r1,r3"]
        retire = [f"ldrb r1,[r5,#{pong_slot.LAYOUT}]", "cmp r1,#1", "bne current",
                  "movs r1,#0", *pong_slot.forget_lines("r5", "r1", slot_8k=True),
                  f"strb r1,[r5,#{pong_slot.DIAG}]", "current:"]
    return _code(builder, "period", [
        "cmp r0,#0", "beq native", "push {r4-r7,lr}", "sub sp,#4", "mov r4,r0",
        *lookup("r5"), "beq unchanged",
        f"ldrb r1,[r5,#{OFFSET + ON}]", f"ldrb r2,[r5,#{CONTROL + core.FLAGS}]", "orrs r1,r2",
        *check_layout, "beq unchanged",
        ".hword 0xf3ef,0x8710", "cpsid i", f"ldrb r2,[r5,#{CONTROL + core.FLAGS}]",
        f"tst r2,#{core.SPLIT}", "beq set", "push.w {r1-r3,r12}",
        f"movs r0,#{NATIVE}", *_call(select), "pop.w {r1-r3,r12}",
        "set:", "mov r0,r4", *_call(PERIOD),
        "push.w {r0-r3,r12,lr}", "mrs r6,apsr", *retire,
        f"movs r0,#{QUALIFY}", *_call(select),
        "pop.w {r0-r3,r12,lr}", "msr apsr_nzcvq,r6", ".hword 0xf387,0x8810",
        "add sp,#4", "pop {r4-r7,pc}",
        "unchanged:", "mov r0,r4", "add sp,#4", "pop.w {r4-r7,lr}",
        "native:", *_tail(PERIOD),
    ])


def _radio(builder, entries):
    watch = []
    if "slot_phase" in entries:
        from . import pong_slot

        eight = "eight_k" in entries["slot_phase"]
        watch = [
            f"ldrb r0,[r2,#{pong_slot.WANTED}]", f"ldrh r1,[r2,#{pong_slot.OWNED}]", "orrs r0,r1",
            "beq legacy",
            *rf_dispatch(T.MOUSE, T.MOUSE_TIMER, RADIO_TIMER, pong_slot.GRTC, T.MOUSE_TIMER_READY,
                         RF_NATIVE, entries["slot_phase"]["observe"], session=True,
                         capture_fault=4 if eight else 2),
            "legacy:",
        ]
    dispatch = _code(builder, "radio_dispatch", [
        *lookup("r2"), "beq native", *watch, f"ldrb r1,[r2,#{CONTROL + core.FLAGS}]",
        f"tst r1,#{core.SPLIT}", "beq native", "push.w {r4-r8,lr}", "mov r4,r2", "mov r5,r1",
        f"ldrb r0,[r4,#{pong_clock.READY}]", "cmp r0,#1", "bne unchanged",
        f"ldr r0,={T.MOUSE_TRANSPORT:#x}", "ldrb r0,[r0]", "cmp r0,#1", "bne unchanged",
        f"add r4,#{CONTROL}", f"ldr r7,={RF_LINK:#x}", "ldrb r1,[r7,#1]", "ldrb r2,[r7,#2]",
        "cmp r1,#0", "beq lost_before", "cmp r2,#0", "beq lost_before",
        f"ldr r1,={RADIO_TIMER:#x}", "ldr.w r0,[r1,#0x158]", "cmp r0,#0", "beq unchanged",
        "ldr.w r0,[r1,#0x54c]", f"ldr r1,={RADIO_BASE:#x}", "ldrh r1,[r1]", "cmp r0,r1", "bne stretched",
        f"ldrb r1,[r4,#{core.COUNTDOWN}]", "cbz r1,full", "subs r1,#1",
        f"strb r1,[r4,#{core.COUNTDOWN}]", "b unchanged",
        "full:", "ldrb.w r6,[r7,#0x186]", "cmp r6,#8", "bne unchanged",
        "orr r6,r6,#0x300",
        f"ldr r0,={T.MOUSE_TIMER:#x}", "ldr.w r1,[r0,#0x200]", "cmp r1,#2", "bne unchanged",
        "ldr.w r1,[r0,#0x544]", "ldrh r2,[r4]", "cmp r1,r2", "bne unchanged",
        "ldr.w r1,[r0,#0x540]", f"ldrh r2,[r4,#{OFFSET + OWN_COMPARE - CONTROL}]", "cmp r1,r2", "bne unchanged",
        "movs r1,#2", "movs r2,#0", *_call(entries["capture"]),
        "mov r8,r0", "b execute",
        "stretched:", f"and r5,r5,#{core.SPLIT | core.AWAIT_WRAP | core.DISCARD_FIRST}",
        f"strb r5,[r4,#{core.FLAGS}]", "movs r0,#0", f"strb r0,[r4,#{core.COUNTDOWN}]", "b unchanged",
        "lost_before:", "movs r6,#0", f"movw r8,#{core.SENTINEL}",
        "execute:", "movs r0,#0", *_call(RF_NATIVE), "mov r7,r0",
        # A fresh frame can be staged before this IRQ; a Q2 cursor change
        # is not a publication receipt. Exclude state 4/6 retries and key-only reports.
        "tst r6,#0x300", "beq phase", f"ldr r0,={RF_LINK:#x}", "ldrb.w r0,[r0,#0x186]",
        "cmp r0,#4", "bne phase", f"ldr r0,={RF_PUBLISHED_KIND:#x}", "ldrb r0,[r0]",
        "cmp r0,#2", "bne done", f"ldr r0,={RF_PACKETPTR:#x}", "ldr r0,[r0]", f"ldr r1,={RF_DMA:#x}",
        "cmp r0,r1", "bne done", "ldrb r0,[r1,#2]", "and r0,r0,#7", "cmp r0,#2", "bne done",
        "ldrb r5,[r1]", "cmp r5,#7", "beq first_xy", "cmp r5,#11", "bne done",
        "ldrh r0,[r1,#8]", "ldrh r2,[r1,#10]", "orrs r0,r2", "bne motion",
        "first_xy:", "ldrh r0,[r1,#4]", "ldrh r2,[r1,#6]", "orrs r0,r2", "beq done",
        "motion:", "orr r6,r6,#0x400",
        "phase:", "mov r0,r4", "mov r1,r8", "mov r2,r6", *_call(entries["phase"]),
        "done:", "mov r0,r7", "pop.w {r4-r8,pc}", "unchanged:", "pop.w {r4-r8,lr}",
        "native:", "movs r0,#0", *_tail(RF_NATIVE),
    ])
    # IRQ40 enters copied RAM code with the native stack-alignment contract.
    return _code(builder, "radio", [
        "mov r0,sp", "bic.w r1,r0,#7", "mov sp,r1", "push {r0,lr}",
        "movs r0,#0", *_call(dispatch), "pop.w {r0,lr}", "mov sp,r0", "bx lr",
    ])


def radio_hook(entry):
    site = T.MOUSE_PLOCK_IRQ_SITE
    return absolute_jump(entry, T.mouse_runtime(site), len(T.MOUSE_PLOCK_SITES[site]))


def _command(builder, select, observe):
    return _code(builder, "command", [
        "push.w {r4-r10,lr}", "mov r4,r0", "ldrb r7,[r4,#7]", "ldrb r0,[r4,#6]", "cmp r0,#0", "bne bad",
        "ldrb r0,[r4,#5]", "ldrb r3,[r4,#3]", f"cmp r0,#{P.GET}", "beq get",
        f"cmp r0,#{P.SET}", "bne bad", "ldrb r6,[r4,#8]", "cmp r6,#1", "bhi bad",
        "movs r8,#0", f"cmp r7,#{P.IDLE_TRACKING}", "bne set_lock", "cmp r3,#3", "bne bad", "b store",
        "set_lock:", "cmp r3,#5", "bne bad", "ldrb r0,[r4,#9]", "ldrb r1,[r4,#10]",
        "orr r8,r0,r1,lsl #8", "movw r0,#499", "cmp r8,r0", "bhi bad",
        "store:", *lookup("r5"), "bne have", "orrs r0,r8,r6", "beq no_context",
        *_call(builder.session["ensure"]), "mov r5,r0", "cmp r5,#0", "beq bad", "have:",
        f"cmp r7,#{P.IDLE_TRACKING}", "beq store_idle", "mov r0,r5", *_call(observe),
        ".hword 0xf3ef,0x8910", "cpsid i", f"strb r6,[r5,#{OFFSET + ON}]", f"strh r8,[r5,#{OFFSET + LEAD}]",
        f"movs r0,#{QUALIFY}", *_call(select), ".hword 0xf389,0x8810", "b reply",
        "store_idle:", "lsls r0,r6,#7", f"strb r0,[r5,#{OFFSET + IDLE}]", "b reply",
        "get:", "cmp r3,#2", "bne bad", *lookup("r5"), "beq no_context",
        "reply:", f"cmp r7,#{P.IDLE_TRACKING}", "beq idle",
        f"ldrb r6,[r5,#{OFFSET + ON}]", f"ldrh r8,[r5,#{OFFSET + LEAD}]", "b lock",
        "idle:", f"ldrb r6,[r5,#{OFFSET + IDLE}]", "lsrs r6,#7", "b idle_done",
        "no_context:", "movs r6,#0", "movs r8,#0", f"cmp r7,#{P.IDLE_TRACKING}", "beq idle_done",
        "lock:", "strb r8,[r4,#9]", "lsr r0,r8,#8", "strb r0,[r4,#10]",
        "cmp r8,#0", "it eq", f"moveq r8,#{DEFAULT_LEAD}", "strb r8,[r4,#11]", "lsr r0,r8,#8",
        "strb r0,[r4,#12]", "movs r0,#7", "b publish",
        "idle_done:", "movs r0,#3", "publish:", "strb r6,[r4,#8]", "strb r0,[r4,#3]",
        "movs r0,#1", "pop.w {r4-r10,pc}", "bad:", "movs r0,#0", "pop.w {r4-r10,pc}",
    ])


def install_core(builder, *, slot=False, slot_8k=False):
    if (builder.target.model, builder.target.role) != (T.MOUSE.model, T.MOUSE.role):
        raise ValueError("PONG LOCK requires the PONG Mouse APP")
    for address, expected in _GUARDS.items():
        if any(builder.image.mem.get(address + i) != byte for i, byte in enumerate(expected)):
            raise ValueError(f"PONG LOCK preimage changed at {address:#x}")
    if builder.extension_range is None:
        builder.prepare()
    if slot_8k and not slot:
        raise ValueError("PONG 8K phase requires the slot controller")
    entries = core.install_control(builder, target=_TARGET, telemetry=False, state_offset=CONTROL,
                                   settings_distance=CONTROL - OFFSET)
    if slot:
        from . import pong_slot

        entries["slot_phase"] = pong_slot.install_core(builder, entries, slot_8k=slot_8k)
    eight = entries.get("slot_phase", {}).get("eight_k")
    return dict(**entries, select=_select(builder, entries["apply"], slot=slot, eight=eight))


def install(builder, entries, *, clock):
    if getattr(builder, "session", {}).get("bytes", 0) < STATE_END:
        raise ValueError("PONG LOCK requires its shared heap region")
    if "slot_phase" in entries:
        from . import pong_slot

        pong_slot.install_report(builder, entries["slot_phase"])
    select = entries["select"]
    rate = _period(builder, select, slot_8k="eight_k" in entries.get("slot_phase", {}))
    radio = _radio(builder, entries)
    for site, original in T.MOUSE_PLOCK_RATE_SITES.items():
        builder.patch(site, original, assemble(f"bl #{rate:#x}", site), "select PONG LOCK on native report period")
    site = T.MOUSE_PLOCK_IRQ_SITE
    builder.patch(site, T.MOUSE_PLOCK_SITES[site], radio_hook(radio),
                  "observe original RF frame publication for PONG LOCK")
    return dict(**entries, rate=rate, radio=radio, control=_command(builder, select, clock["observe"]),
                ensure=builder.session["ensure"], state_offset=OFFSET, state_bytes=STATE_BYTES,
                periods_us=[250, 500, 1000], default=False, persistence="session")


def handlers(metadata):
    return ((P.LOCK, "pong_lock", ["pong_lock:", "b pong_idle"]),
            (P.IDLE_TRACKING, "pong_idle", [
                "pong_idle:", "mov r0,r4", *_call(metadata["control"]),
                "cmp r0,#1", "bne.w bad", "pop {r0-r4,pc}",
            ]))
