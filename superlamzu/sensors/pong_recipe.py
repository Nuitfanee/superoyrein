"""PONG PAW3950 recipe selection in the shared SLZ1 envelope."""
from dataclasses import dataclass

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as P
from superlamzu.platforms.thumb import call, tail
from superlamzu.targets.pong_zero import (
    MOUSE, MOUSE_LANDING_STANDBY_WRITE, MOUSE_POLICY_STATE, MOUSE_POLICY_STATE_BYTES, MOUSE_QUEUE2,
    MOUSE_QUEUE_STRIDE, MOUSE_RADIO_SHIFT, MOUSE_RECIPE_LANDING_SNAPSHOT, MOUSE_RECIPE_SITES, MOUSE_SESSION_POINTER,
    NativeImage,
)

from .pong_sensor_state import LOAD_PRIMASK, RIPPLE_CHOICE, SAVE_PRIMASK
from .recipe import DEADZONE_VALUES, HIGH_DPI_VALUES, LANDING_FIELDS, LANDING_VALUES

CAPABILITIES, LEGACY_CAPABILITIES = 0x0F, 0x08
STOCK, PENDING, VERIFIED, FAILED, PAGE_FAULT = range(5)
CONTROL, DIRTY, STATUS, MODE, CURRENT_MODE, NEXT_MODE, EFFECT, SNAPSHOT_DIRTY = range(8)
LANDING_DIRTY, HIGH_DPI_DIRTY, DEADZONE_DIRTY, DOWNSHIFT_DIRTY = (1 << n for n in range(4))
LANDING_SNAPSHOT = MOUSE_RECIPE_LANDING_SNAPSHOT
SNAP_4D, SNAP_54, SNAP_78, SNAP_79 = (1 << n for n in range(4))
SNAP_REST, SNAP_ALL = SNAP_78 | SNAP_79, SNAP_4D | SNAP_54 | SNAP_78 | SNAP_79
MODE_RELOAD, REST_UPDATE = 0x80, 0x04
RIPPLE_FIELD, DEADZONE_FIELD = (0x0D, 0x4F), (0x06, 0x6B)
LANDING_MASK, HIGH_DPI_MASK, DEADZONE_MASK = 0x07, 0x38, 0xC0
# PAW3950 uses 0x004F for both axes, except m4v2/m5 use 0x0095.
DOWNSHIFT_FIELDS = ((5, 0x44), (0, 0x4F), (0, 0x4E), (0, 0x52), (0, 0x51))
DOWNSHIFT_OVERRIDE = (0x45, 0x57, 0x02, 0x57, 0x02)


@dataclass(frozen=True)
class NativeRecipeLayout:
    target: NativeImage
    state: int
    state_bytes: int
    queue: int
    record_header: int
    records: int
    limit: int
    session_pointer: int
    snapshot: int
    ripple: int
    standby_site: int
    standby_original: bytes


NATIVE_RECIPE_LAYOUT = NativeRecipeLayout(
    MOUSE, MOUSE_POLICY_STATE, MOUSE_POLICY_STATE_BYTES, MOUSE_QUEUE2, 4, 9,
    min(MOUSE_RADIO_SHIFT, MOUSE_QUEUE2 + MOUSE_QUEUE_STRIDE),
    MOUSE_SESSION_POINTER, LANDING_SNAPSHOT, RIPPLE_CHOICE, MOUSE_LANDING_STANDBY_WRITE,
    MOUSE_RECIPE_SITES[MOUSE_LANDING_STANDBY_WRITE],
)


def valid_effect_lines(value="r1", temp="r3", bad="bad"):
    """Validate the shared op26 effect byte without changing its value."""
    return [
        f"and {temp},{value},#{LANDING_MASK}", f"cmp {temp},#4", f"bhi.w {bad}", f"cmp {temp},#1", f"beq.w {bad}",
        f"ubfx {temp},{value},#3,#3", f"cmp {temp},#4", f"bhi.w {bad}",
        f"lsrs {temp},{value},#6", f"cmp {temp},#2", f"beq.w {bad}",
    ]


def pending_lines(state="r2", scratch="r0", temp="r1"):
    return [
        f"ldrb {scratch},[{state},#{CONTROL}]", f"ldrb {temp},[{state},#{EFFECT}]",
        f"orrs {scratch},{temp}", f"ldrb {temp},[{state},#{DIRTY}]", f"orrs {scratch},{temp}",
        "it ne", f"movne {scratch},#{PENDING}", f"strb {scratch},[{state},#{STATUS}]",
    ]


def _rows(fields, values):
    return bytes(x for (bank, register), value in zip(fields, values, strict=True)
                 for x in (bank, register, 0, value))


def _snapshot(b, restore, layout):
    # Read only the bytes which the just-completed native event overwrote.
    # The unmodified snapshot bytes still own the underlying stock values.
    reads = []
    for index, (bank, register) in enumerate(LANDING_FIELDS):
        same_page = [f"tst r4,#{SNAP_78}", f"bne selected{index}"] if index == 3 else []
        reads += [
            f"tst r4,#{1 << index}", f"beq skip{index}", *same_page, f"movs r1,#{bank}", "movs r0,#127",
            *call(layout.target.WR, target=layout.target), "cmp r0,#0", "beq.w failed",
            f"selected{index}:", f"movs r0,#{register}", "mov r1,sp",
            *call(layout.target.RD, target=layout.target), "cmp r0,#0", "beq failed", "ldrb r0,[sp]",
            f"strb r0,[r5,#{index}]", f"skip{index}:",
        ]
    return b.code("pong_recipe_capture_landing", [
        "push {r4-r6,lr}", "sub sp,#8", "mov r4,r0", f"ldr r5,={layout.snapshot:#x}",
        *reads, "movs r4,#1", "b restore", "failed:", "movs r4,#0", "restore:",
        *call(restore, target=layout.target), "cmp r0,#1", "ite eq", "moveq r0,r4", "movne r0,#2",
        "add sp,#8", "pop {r4-r6,pc}", ".ltorg",
    ])


def _standby_snapshot_marker(b, layout):
    # Native shallow standby rewrites 00:78/79 outside the worker. Record
    # that only while a landing override owns them; leave the native WR intact.
    entry = b.code("pong_recipe_landing_standby", [
        f"ldr r2,={layout.state:#x}", f"ldrb r3,[r2,#{DIRTY}]",
        f"tst r3,#{LANDING_DIRTY}", "beq native", f"ldrb r3,[r2,#{SNAPSHOT_DIRTY}]",
        f"orr r3,r3,#{SNAP_REST}", f"strb r3,[r2,#{SNAPSHOT_DIRTY}]",
        "native:", *tail(layout.target.WR, target=layout.target), ".ltorg",
    ])
    site = layout.standby_site
    b.patch(site, layout.standby_original, assemble(f"bl #{entry:#x}", site),
            "preserve the opt-in landing stock snapshot across native shallow standby")
    return entry


def changed_lines(generation, *, session_pointer=MOUSE_SESSION_POINTER):
    """Advance the shared intent generation inside the policy writer's IRQ mask."""
    if generation != session_pointer + 3 or generation & 3:
        raise ValueError("PONG recipe generation must use its aligned queue-tail word")
    return [f"ldr r0,={generation:#x}", "ldr r1,[r0]", "adds r1,#1", "str r1,[r0]"]


def _command(b, generation, enqueue):
    from .pong_cpi import CPI_BLOCKED, PAGE_UNKNOWN
    from .pong_sensor_state import (
        CE_RECIPE, LOAD_PRIMASK, RATE_FLAG, REQUEST_TAG, SAVE_PRIMASK, _rate_flag, _request, _retire_work,
    )

    return b.code("pong_sensor_recipe_command", [
        "push {r4-r6,lr}", "mov r4,r0", "ldrb r0,[r4,#6]", "cmp r0,#0", "bne.w bad",
        "ldrb r0,[r4,#5]", f"cmp r0,#{P.GET}", "beq get", f"cmp r0,#{P.SET}", "bne.w bad",
        "ldrb r0,[r4,#3]", "cmp r0,#5", "bne.w bad", "ldrb r0,[r4,#8]",
        f"cmp r0,#{P.SENSOR_RECIPE_VERSION}", "bne.w bad",
        "ldrb r0,[r4,#9]", "cmp r0,#0", "bne.w bad", "ldrb r3,[r4,#10]", "cmp r3,#1", "bhi.w bad",
        f"ldr r2,={MOUSE_POLICY_STATE:#x}", SAVE_PRIMASK, "cpsid i", *_request("r1", "r2"),
        f"bic r1,r1,#{P.TUNE_FIX_AB}", "orrs r1,r3", f"orr r1,r1,#{REQUEST_TAG}", "strb r1,[r2]",
        "movs r3,#0", "strb r3,[r2,#1]", "strb r3,[r2,#2]", *_retire_work("r3", "r2"),
        "strb r3,[r2,#5]", *changed_lines(generation), LOAD_PRIMASK, *call(enqueue, target=MOUSE), "b reply",
        "get:", "ldrb r0,[r4,#3]", "cmp r0,#2", "bne.w bad",
        "reply:", f"ldr r2,={MOUSE_POLICY_STATE:#x}", SAVE_PRIMASK, "cpsid i", *_request("r0", "r2"),
        f"and r1,r0,#{P.TUNE_FIX_AB}", "strb r1,[r4,#11]",
        f"ubfx r1,r0,#{P.TUNE_CE_LITE.bit_length() - 1},#1", "strb r1,[r4,#18]",
        "ldrb r6,[r2,#6]", f"tst r6,#{PAGE_UNKNOWN}", "bne fault",
        f"tst r6,#{CPI_BLOCKED}", "bne pending", "ldrb r5,[r2,#2]",
        f"tst r0,#{P.TUNE_CE_LITE}", "beq status", "ldrb r0,[r2,#4]", f"cmp r0,#{CE_RECIPE}",
        "bne status", *_rate_flag("r0", "r1"), "eors r0,r5", f"tst r0,#{RATE_FLAG}", "beq status",
        "pending:", f"movs r5,#{PENDING}", "b status",
        "fault:", f"movs r5,#{PAGE_FAULT}", "b mode",
        "status:", "ands r5,r5,#3", "it eq", f"moveq r5,#{PENDING}",
        "mode:", "movs r6,#0", f"cmp r5,#{VERIFIED}", "it eq", "ldrbeq r6,[r2,#3]",
        "strb r5,[r4,#12]", "strb r6,[r4,#13]",
        f"ldr r0,={generation:#x}", "ldr r0,[r0]", "strh r0,[r4,#14]",
        "lsrs r0,#16", "strh r0,[r4,#16]", LOAD_PRIMASK,
        f"movw r0,#{P.SENSOR_RECIPE_VERSION | LEGACY_CAPABILITIES << 8}", "strh r0,[r4,#8]", "movs r0,#0",
        "strb r0,[r4,#10]", "movs r0,#13", "strb r0,[r4,#3]",
        "movs r0,#1", "pop {r4-r6,pc}", "bad:", "movs r0,#0", "pop {r4-r6,pc}", ".ltorg",
    ])


def _native_command(b, generation, enqueue, layout):
    return b.code("pong_sensor_recipe_command", [
        "push {r4,lr}", "mov r4,r0", "ldrb r0,[r4,#6]", "cmp r0,#0", "bne.w bad",
        "ldrb r0,[r4,#5]", f"cmp r0,#{P.GET}", "beq get", f"cmp r0,#{P.SET}", "bne.w bad",
        "ldrb r0,[r4,#3]", "cmp r0,#5", "bne.w bad", "ldrb r0,[r4,#8]",
        f"cmp r0,#{P.SENSOR_RECIPE_VERSION}", "bne.w bad",
        "ldrb r0,[r4,#9]", *valid_effect_lines(value="r0", temp="r1"),
        "ldrb r3,[r4,#10]", "cmp r3,#1", "bhi.w bad",
        f"ldr r2,={layout.state:#x}", SAVE_PRIMASK, "cpsid i", f"strb r3,[r2,#{CONTROL}]",
        f"strb r0,[r2,#{EFFECT}]", *pending_lines(),
        *changed_lines(generation, session_pointer=layout.session_pointer),
        LOAD_PRIMASK, *call(enqueue, target=layout.target), "b reply",
        "get:", "ldrb r0,[r4,#3]", "cmp r0,#2", "bne bad",
        "reply:", f"ldr r2,={layout.state:#x}", SAVE_PRIMASK, "cpsid i",
        f"ldrb r1,[r2,#{EFFECT}]", "strb r1,[r4,#10]",
        f"ldrb r1,[r2,#{CONTROL}]", "strb r1,[r4,#11]", f"ldrb r1,[r2,#{STATUS}]",
        "strb r1,[r4,#12]", "movs r0,#0", f"cmp r1,#{VERIFIED}", "it eq", f"ldrbeq r0,[r2,#{MODE}]",
        "strb r0,[r4,#13]", f"ldr r0,={generation:#x}", "ldr r0,[r0]", "strh r0,[r4,#14]",
        "lsrs r0,#16", "strh r0,[r4,#16]", LOAD_PRIMASK,
        f"movw r0,#{P.SENSOR_RECIPE_VERSION | CAPABILITIES << 8}", "strh r0,[r4,#8]", "movs r0,#0",
        "strb r0,[r4,#18]", "movs r0,#13", "strb r0,[r4,#3]",
        "movs r0,#1", "pop {r4,pc}", "bad:", "movs r0,#0", "pop {r4,pc}", ".ltorg",
    ])


def _native_finish(b, generation, transaction, restore, layout):
    landing = b.alloc("pong_recipe_landing_rows", b"".join(_rows(LANDING_FIELDS, values)
                                                           for values in LANDING_VALUES), alignment=4)
    high_dpi = b.alloc("pong_recipe_high_dpi_values", bytes(HIGH_DPI_VALUES), alignment=4)
    normal, high, override = (
        b.alloc(f"pong_recipe_downshift_{label}", _rows(DOWNSHIFT_FIELDS, values), alignment=4)
        for label, values in (("low", (0x05, 0x4F, 0, 0x4F, 0)),
                              ("high", (0x05, 0x95, 0, 0x95, 0)), ("suppress", DOWNSHIFT_OVERRIDE))
    )
    capture = _snapshot(b, restore, layout)
    landing_restore = [
        line for i, (bank, register) in enumerate(LANDING_FIELDS)
        for line in (f"ldrb r1,[r0,#{i}]", f"movw r2,#{bank | register << 8}", "orr r2,r2,r1,lsl #24",
                     "str r2,[r11],#4")
    ]
    return b.code("pong_recipe_finish", [
        "push {r4-r11,lr}", "sub sp,#52", f"ldr r4,={layout.state:#x}", "mov r5,r0", "mov r11,r1",
        SAVE_PRIMASK, "cpsid i", f"ldrb r6,[r4,#{EFFECT}]", f"ldrb r0,[r4,#{CONTROL}]", "orr r6,r6,r0,lsl #8",
        f"ldrb r8,[r4,#{DIRTY}]", "movs r9,#0", f"ldrb r10,[r4,#{SNAPSHOT_DIRTY}]",
        # A new native recipe overwrote deadzone and downshift. Refresh just the
        # landing bytes it wrote; 18:54 is preserved by the native mode tables.
        f"tst r11,#{MODE_RELOAD}", "beq forced_event",
        f"bic r8,r8,#{DEADZONE_DIRTY | DOWNSHIFT_DIRTY}", f"strb r8,[r4,#{DIRTY}]",
        f"tst r8,#{LANDING_DIRTY}", "beq select", f"orr r10,r10,#{SNAP_4D}",
        f"tst r11,#{REST_UPDATE}", "it ne", f"orrne r10,r10,#{SNAP_REST}", "cmp r5,#0x41",
        "itt lo", f"orrlo r10,r10,#{SNAP_REST}", "blo select", "cmp r5,#0x53", "it eq",
        f"orreq r10,r10,#{SNAP_79}", "b select",
        "forced_event:", "cmp r11,#0", "beq status", f"tst r8,#{LANDING_DIRTY}", "it ne",
        "orrne r10,r10,r11", "b select",
        "status:", f"ldrb r3,[r4,#{STATUS}]", f"cmp r3,#{VERIFIED}", "beq unchanged",
        "select:", "orrs r0,r6,r8", "bne apply", f"strb r0,[r4,#{STATUS}]",
        "unchanged:", LOAD_PRIMASK, "movs r0,#1", "b out",
        "apply:", f"ldr r7,={generation:#x}", "ldr r7,[r7]",
        f"tst r8,#{LANDING_DIRTY}", "bne save_capture", f"tst r6,#{LANDING_MASK}", "it ne",
        f"movne r10,#{SNAP_ALL}", "save_capture:", f"strb r10,[r4,#{SNAPSHOT_DIRTY}]", LOAD_PRIMASK,
        "cmp r10,#0", "beq prepare", "mov r0,r10", *call(capture, target=layout.target),
        "cmp r0,#1", "bne.w publish",
        "movs r10,#0", f"strb r10,[r4,#{SNAPSHOT_DIRTY}]",
        "prepare:", "mov r11,sp", f"ands r0,r6,#{LANDING_MASK}", "beq restore_landing",
        f"orr r9,r9,#{LANDING_DIRTY}", "subs r0,#2", f"ldr r1,={landing:#x}", "add r0,r1,r0,lsl #4",
        "movs r1,#4", "b copy_landing", "restore_landing:", f"tst r8,#{LANDING_DIRTY}", "beq ripple",
        f"ldr r0,={layout.snapshot:#x}", *landing_restore, "b ripple",
        "copy_landing:", "ldr r2,[r0],#4", "str r2,[r11],#4", "subs r1,#1", "bne copy_landing",
        "ripple:", "ubfx r0,r6,#3,#3", "cbz r0,stock_ripple",
        f"orr r9,r9,#{HIGH_DPI_DIRTY}", f"ldr r1,={high_dpi:#x}", "subs r0,#1", "ldrb r1,[r1,r0]",
        "b ripple_row", "stock_ripple:", f"tst r8,#{HIGH_DPI_DIRTY}", "beq deadzone",
        f"ldr r1,={layout.ripple:#x}", "ldrb r1,[r1]", "cmp r1,#0", "ite eq", "moveq r1,#128",
        "movne r1,#130", "ripple_row:", f"movw r2,#{RIPPLE_FIELD[0] | RIPPLE_FIELD[1] << 8}",
        "orr r2,r2,r1,lsl #24", "str r2,[r11],#4",
        "deadzone:", "lsrs r0,r6,#6", "ands r0,r0,#3", "cbz r0,stock_deadzone",
        f"orr r9,r9,#{DEADZONE_DIRTY}", "cmp r0,#1", "ite eq",
        f"moveq r1,#{DEADZONE_VALUES[1]}", f"movne r1,#{DEADZONE_VALUES[3]}", "b deadzone_row",
        "stock_deadzone:", f"tst r8,#{DEADZONE_DIRTY}", "beq downshift", f"movs r1,#{DEADZONE_VALUES[0]}",
        "deadzone_row:", f"movw r2,#{DEADZONE_FIELD[0] | DEADZONE_FIELD[1] << 8}",
        "orr r2,r2,r1,lsl #24", "str r2,[r11],#4",
        "downshift:", "tst r6,#256", "beq stock_downshift", f"orr r9,r9,#{DOWNSHIFT_DIRTY}",
        f"ldr r0,={override:#x}", "b downshift_rows", "stock_downshift:",
        f"tst r8,#{DOWNSHIFT_DIRTY}", "beq strobe",
        f"ldr r0,={normal:#x}", "cmp r5,#0x42", "beq high", "cmp r5,#0x53", "bne downshift_rows",
        "high:", f"ldr r0,={high:#x}", "downshift_rows:", "movs r1,#5",
        "copy_downshift:", "ldr r2,[r0],#4", "str r2,[r11],#4", "subs r1,#1", "bne copy_downshift",
        "strobe:", "orr r0,r8,r9", f"tst r0,#{HIGH_DPI_DIRTY | DOWNSHIFT_DIRTY}", "beq transact",
        "movw r2,#0x4700", "movt r2,#0x0100", "str r2,[r11],#4",
        "transact:", "mov r1,sp", "subs r1,r11,r1", "lsrs r1,#2", "mov.w r0,#1", "beq publish",
        "orr r0,r8,r9", f"strb r0,[r4,#{DIRTY}]", "mov r0,sp", "movs r2,#1",
        *call(transaction, target=layout.target),
        "publish:", SAVE_PRIMASK, "cpsid i",
        f"ldr r1,={generation:#x}", "ldr r1,[r1]", "cmp r1,r7", "bne stale",
        "cmp r0,#1", "bne failed", f"strb r9,[r4,#{DIRTY}]", "movs r1,#0",
        "cmp r6,#0", "it ne", f"movne r1,#{VERIFIED}", f"strb r5,[r4,#{MODE}]", "b status_store",
        "failed:", "cmp r0,#2", "ite eq", f"moveq r1,#{PAGE_FAULT}", f"movne r1,#{FAILED}",
        "status_store:", f"strb r1,[r4,#{STATUS}]", "stale:", LOAD_PRIMASK,
        "out:", "add sp,#52", "pop {r4-r11,pc}", ".ltorg",
    ])


def install(b, *, generation, enqueue, transaction=None, restore=None, native_layout=NATIVE_RECIPE_LAYOUT):
    if (b.target.model, b.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG recipe requires the PONG Mouse APP")
    if transaction is not None:
        layout = native_layout
        if (restore is None or SNAPSHOT_DIRTY >= layout.state_bytes
                or not layout.queue + layout.record_header + layout.records * 12 <= layout.state
                or not layout.state + layout.state_bytes <= layout.session_pointer
                or not generation + 4 <= layout.snapshot
                or not layout.snapshot + len(LANDING_FIELDS) <= layout.limit):
            raise ValueError("PONG recipe landing snapshot exceeds the native queue tail")
        return dict(command=_native_command(b, generation, enqueue, layout), generation=generation,
                    finish=_native_finish(b, generation, transaction, restore, layout), state=layout.state,
                    control_offset=CONTROL, effect_offset=EFFECT, state_bytes=layout.state_bytes,
                    landing_snapshot=layout.snapshot, landing_snapshot_bytes=len(LANDING_FIELDS),
                    landing_standby=_standby_snapshot_marker(b, layout), landing_standby_write=layout.standby_site,
                    operation=P.SENSOR_RECIPE, version=P.SENSOR_RECIPE_VERSION, supported=CAPABILITIES,
                    persistence="session-only")
    return dict(command=_command(b, generation, enqueue), generation=generation,
                operation=P.SENSOR_RECIPE, version=P.SENSOR_RECIPE_VERSION,
                supported=LEGACY_CAPABILITIES, persistence="session-only")


def command_lines(metadata, *, target=MOUSE):
    return (P.SENSOR_RECIPE, "sensor_recipe", [
        "sensor_recipe:", "mov r0,r4", *call(metadata["command"], target=target),
        "cmp r0,#1", "bne.w bad", "pop {r0-r4,pc}",
    ])


def verify(candidate, original, *, metadata):
    """Verify the exported downshift alias and its shared policy generation."""
    from superlamzu.platforms.emulation import Arm
    from .pong_policy import _PolicyReplay, _SensorReplay, _packet, replay_layout
    from .pong_policy_checks import rebuild_queues
    from .pong_sensor_state import NATIVE_BSS_CLEAR

    if not __debug__:
        raise RuntimeError("PONG recipe verification requires Python without -O")
    entry, generation = metadata["command"], metadata["generation"]
    caps = metadata["supported"]
    if caps != LEGACY_CAPABILITIES:
        raise ValueError("PONG recipe advertises unsupported fields")
    if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
        raise ValueError("PONG recipe entry is outside the APP tail")
    recipe, policy = (0, P.SENSOR_RECIPE), (0, P.SENSOR_POLICY)

    def confirm(board, command, payload, *, control, state, mode, revision, ce_lite):
        expected = bytes((*recipe, P.SENSOR_RECIPE_VERSION, caps, 0, control, state, mode))
        expected += revision.to_bytes(4, "little") + bytes((ce_lite,))
        header = bytes((0xA1, 0, 0, len(expected), P.GROUP, command))
        reply = board.exchange(command, payload)
        assert reply == (header + expected).ljust(64, b"\0")
        assert P.decode_recipe(reply[6:19])["generation"] == revision

    invalid = ((P.SET, (*recipe, P.SENSOR_RECIPE_VERSION, 2, 1)), (P.SET, (*recipe, 1, 64, 1)),
               (P.SET, (*recipe, 1, 8, 1)), (P.SET, (*recipe, 2, 0, 1)), (P.SET, (*recipe, 1, 0, 2)),
               (P.SET, (*recipe, 1, 0, 0, 0)), (P.GET, (1, P.SENSOR_RECIPE)))
    with Arm(candidate, layout=replay_layout()) as cpu:
        board = _PolicyReplay(cpu)
        cpu.uc.mem_write(MOUSE_POLICY_STATE - 1, b"\xa7" * 9)
        cpu.run(NATIVE_BSS_CLEAR, count=250000)
        assert bytes(cpu.uc.mem_read(MOUSE_POLICY_STATE - 1, 9)) == b"\0" * 9
        board.sensor = _SensorReplay(cpu)
        board.setup_queue()
        confirm(board, P.GET, recipe, control=1, state=PENDING, mode=0, revision=0, ce_lite=1)
        for command, payload in invalid:
            assert board.exchange(command, payload) == b"\xA2" + _packet(command, payload)[1:]
        assert not board.pending_sensor() and not board.sensor.events and not cpu.u32(generation)
        confirm(board, P.SET, (*recipe, 1, 0, 1), control=1, state=PENDING, mode=0,
                revision=1, ce_lite=1)
        board.post_native_mode(4)
        board.consume_sensor()
        confirm(board, P.GET, recipe, control=1, state=VERIFIED, mode=0x41, revision=1, ce_lite=1)
        board.sensor.events.clear()
        confirm(board, P.SET, (*recipe, 1, 0, 0), control=0, state=PENDING, mode=0, revision=2, ce_lite=1)
        policy_reply = P.decode_sensor_policy(board.exchange(P.GET, policy)[6:14], model=MOUSE.model)
        assert policy_reply["requested"] == P.TUNE_CE_LITE and not board.sensor.events
        assert board.pending_sensor() == 1
        board.consume_sensor()
        assert board.sensor.fields() == (5, 0x4F, 0, 0x4F, 0) and board.sensor.page == 0
        confirm(board, P.GET, recipe, control=0, state=VERIFIED, mode=0x41, revision=2, ce_lite=1)
        board.exchange(P.SET, (*policy, P.POLICY_MASK, P.TUNE_FIX_AB))
        confirm(board, P.GET, recipe, control=1, state=PENDING, mode=0, revision=3, ce_lite=0)
        board.consume_sensor()
        assert board.sensor.fields() == (0x45, 0x57, 2, 0x57, 2) and board.sensor.page == 0
        confirm(board, P.GET, recipe, control=1, state=VERIFIED, mode=0x41, revision=3, ce_lite=0)
        rebuild_queues(cpu)
        confirm(board, P.GET, recipe, control=1, state=PENDING, mode=0, revision=3, ce_lite=0)
        board.post_native_mode(4)
        board.consume_sensor()
        confirm(board, P.GET, recipe, control=1, state=VERIFIED, mode=0x41, revision=3, ce_lite=0)
        assert board.sensor.fields() == (0x45, 0x57, 2, 0x57, 2) and board.sensor.page == 0
    return dict(result="PASS", capabilities=caps, rejections=len(invalid),
                cold_bss=True, queue_rebuild_replay=True,
                shared_operation=P.SENSOR_POLICY, persistence="session-only")
