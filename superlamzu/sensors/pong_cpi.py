"""Verified CPI commits for PONG's native PAW3950 worker."""
from superlamzu.builds.common import assemble
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms.thumb import call
from superlamzu.targets.pong_zero import MOUSE, MOUSE_CPI_SITES as SITES, MOUSE_POLICY_STATE

from .paw3950 import CPI_COMMIT_REGISTER, CPI_MAX, CPI_MIN, CPI_REGISTERS, CPI_STEP


OFFSET, SIZE = 140, 8
APPLIED_XY, STATUS = OFFSET, OFFSET + 4
UNVERIFIED, VERIFIED, PAGE_FAULT, INVALID, APPLYING = range(5)
EVENT, NATIVE_REQUEST, REQUEST_PAIR = 2, 0x0E07C598, 0x0E07C5C0
REQUEST_Y, REQUEST_X = 0x2300B5F8, 0x2300B5FA
MODE, VARIANT, M4_HIGH_CPI = 0x2300D960, 0x2300D95F, 7000
MODE5_RESTORE = 0x0E07CDD8
CPI_BLOCKED, PAGE_UNKNOWN = 2, 1
_GUARDS = {
    **SITES,
    NATIVE_REQUEST: bytes.fromhex("1fb5124b1b78dbb147f23053984228bf1846322838bf3220"),
    0x0E07CCF8: bytes.fromhex("914bbdf808601b78bdf80c40042b0dd1"),
    0x0E07CD56: bytes.fromhex("01214720eff79bf8aee7"),
    0x0E07CDC6: bytes.fromhex("07f0e5f803225d4b44f620601a7006f0b7fa"),
    0x0E07CDD8: bytes.fromhex("5b4b198831297ff66eaf5a4b1c88312c7ff669af"),
}


def native_guards(image):
    for address, source in _GUARDS.items():
        if any(image.mem.get(address + offset) != value for offset, value in enumerate(source)):
            raise ValueError(f"PONG CPI worker preimage changed at {address:#x}")


def _call(entry):
    return call(entry, target=MOUSE)


def requested_pair():
    """Load the native packed Y/X cache in one read, returning X/Y in r0/r1."""
    assert REQUEST_X == REQUEST_Y + 2 and REQUEST_Y % 4 == 0
    return [f"ldr r0,={REQUEST_Y:#x}", "ldr r2,[r0]", "uxth r1,r2", "lsrs r0,r2,#16"]


def _variant_lines(pair, scratch, out):
    return [
        f"movw {out},#{M4_HIGH_CPI}", f"lsrs {scratch},{pair},#16", f"cmp {scratch},{out}",
        "bhs high_cpi", f"uxth {scratch},{pair}", f"cmp {scratch},{out}", "bhs high_cpi",
        f"movs {out},#1", "b variant", "high_cpi:", f"movs {out},#2", "variant:",
    ]


def unverified_status(label):
    """Retire the applied status, retaining the last verified optical pair."""
    return [*lookup("r2"), f"beq {label}", f"movs r0,#{UNVERIFIED}", f"strb r0,[r2,#{STATUS}]", f"{label}:"]


def install(builder, *, transaction, warm_pending=0):
    """Return callbacks for use only behind the native burst gate."""
    if (builder.target.model, builder.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG CPI requires the PONG Mouse APP")
    session = getattr(builder, "session", {})
    if session.get("bytes", 0) < OFFSET + SIZE:
        raise ValueError("PONG CPI requires its reserved session region")
    if transaction not in builder.symbols.values():
        raise ValueError("PONG CPI requires the shared verified SPI transaction")
    native_guards(builder.image)

    request = builder.code("pong_cpi_request", [
        "strd r0,r1,[sp,#8]", "uxth r3,r1", "orr r3,r3,r0,lsl #16",
        f"ldr r2,={REQUEST_Y:#x}", "str r3,[r2]", f"b.w #{REQUEST_PAIR + len(SITES[REQUEST_PAIR]):#x}",
        ".ltorg",
    ])
    builder.patch(REQUEST_PAIR, SITES[REQUEST_PAIR],
                  assemble((f"b.w #{request:#x}", *(("nop",) * 4)), REQUEST_PAIR),
                  "publish the native requested X/Y CPI as one word")
    publish = builder.code("pong_cpi_publish", [
        *lookup("r2"), "beq out", ".hword 0xf3ef,0x8c10", "cpsid i",
        f"cmp r0,#{VERIFIED}", "it eq", f"streq r1,[r2,#{APPLIED_XY}]",
        f"strb r0,[r2,#{STATUS}]", ".hword 0xf38c,0x8810",
        "out:", "bx lr",
    ])
    invalidate = builder.code("pong_cpi_invalidate", [
        f"movs r0,#{UNVERIFIED}", f"b.w #{publish:#x}",
    ])
    precommit = publish
    if warm_pending:
        precommit = builder.code("pong_cpi_precommit", [
            "push {r4,lr}", f"cmp r0,#{INVALID}", "beq current", ".hword 0xf3ef,0x8410", "cpsid i",
            f"ldr r2,={MOUSE_POLICY_STATE:#x}", "ldrb r3,[r2,#6]", f"tst r3,#{warm_pending}", "beq unchanged",
            f"orr r3,r3,#{CPI_BLOCKED}", "strb r3,[r2,#6]",
            f"movs r0,#{UNVERIFIED}", *_call(publish), f"movs r0,#{INVALID}", "b unlock",
            "unchanged:", *_call(publish), "unlock:", ".hword 0xf384,0x8810", "pop {r4,pc}",
            "current:", *_call(publish), "pop {r4,pc}", ".ltorg",
        ])
    rows = []
    for index, (axis, shift, reg) in enumerate(zip(
            ("r4", "r4", "r5", "r5"), (0, 8, 0, 8), CPI_REGISTERS)):
        rows.extend((f"ubfx r1,{axis},#{shift},#8", "orr r1,r1,r1,lsl #8",
                     f"movw r0,#{reg << 8}", "orr r0,r0,r1,lsl #16",
                     f"str r0,[sp,#{4 * index}]"))
    rows.extend((f"ldr r0,={0x01010000 | CPI_COMMIT_REGISTER << 8:#x}", "str r0,[sp,#16]"))
    apply = builder.code("pong_cpi_apply", [
        "push {r4-r7,lr}", "sub sp,#20", "mov r4,r0", "mov r5,r1", "movs r7,#0",
        f"cmp r4,#{CPI_MIN}", "blo invalid", f"cmp r5,#{CPI_MIN}", "blo invalid",
        f"movw r6,#{CPI_MAX}", "cmp r4,r6", "bhi invalid", "cmp r5,r6", "bhi invalid",
        f"movs r0,#{APPLYING}", *_call(publish), f"movs r6,#{CPI_STEP}",
        ".hword 0xfbb4,0xf4f6,0xfbb5,0xf5f6",  # UDIV r4/r5 by r6, matching the worker's M-profile encoding.
        "mul r7,r5,r6", "mul r0,r4,r6",
        "orr r7,r0,r7,lsl #16", "subs r4,#1", "subs r5,#1",
        *rows, "mov r0,sp", "movs r1,#5", "movs r2,#1", *_call(transaction),
        "b result", "invalid:", f"movs r0,#{INVALID}",
        "result:", "mov r1,r7", *_call(precommit), "add sp,#20", "pop {r4-r7,pc}", ".ltorg",
    ])
    variant = builder.code("pong_cpi_active_variant", [
        *lookup("r2"), "beq out", f"ldrb r1,[r2,#{STATUS}]", f"cmp r1,#{VERIFIED}", "bne out",
        f"ldr r2,[r2,#{APPLIED_XY}]", *_variant_lines("r2", "r1", "r0"), "out:", "bx lr",
    ])
    return dict(apply=apply, invalidate=invalidate, publish=publish, request=request, variant=variant,
                ensure=session["ensure"],
                state_offset=OFFSET, state_bytes=SIZE, sensor="PAW3950",
                minimum_cpi=CPI_MIN, maximum_cpi=CPI_MAX, step_cpi=CPI_STEP,
                commit="verified-native-worker", **({"precommit": precommit} if warm_pending else {}))


def install_event(builder, *, metadata, recipe, warm_pending=0, recipe_pending=0):
    """Apply a queued event and perform any m4 transition before the next event."""
    lock = (".hword 0xf3ef,0x8c10", "cpsid i") if warm_pending else ()
    unlock = (".hword 0xf38c,0x8810",) if warm_pending else ()
    return builder.code("pong_cpi_event", [
        "push {r4,lr}", *_call(metadata["apply"]), f"cmp r0,#{INVALID}", "beq out",
        f"ldr r4,={MOUSE_POLICY_STATE:#x}", *lock,
        *(("ldrb r3,[r4,#6]", f"tst r3,#{warm_pending}", "bne warm_changed") if warm_pending else ()),
        f"cmp r0,#{VERIFIED}", "beq applied",
        f"cmp r0,#{PAGE_FAULT}", "ite eq",
        f"moveq r2,#{CPI_BLOCKED | PAGE_UNKNOWN}", f"movne r2,#{CPI_BLOCKED}",
        *((f"and r3,r3,#{recipe_pending}", "orrs r2,r3") if recipe_pending else ()),
        "strb r2,[r4,#6]", *unlock, "b out",
        "applied:", f"and r2,r3,#{recipe_pending}" if recipe_pending else "movs r2,#0",
        "strb r2,[r4,#6]", *unlock, "ldrb r2,[r4,#4]", "cmp r2,#0x41",
        "beq m4", "cmp r2,#0x42", "bne out",
        "m4:", f"ldr r2,={MODE:#x}", "ldrb r2,[r2]", "cmp r2,#4", "bne out",
        *_variant_lines("r1", "r3", "r0"), f"ldr r2,={VARIANT:#x}", "ldrb r2,[r2]", "cmp r0,r2",
        "beq success", "orr r0,r0,#0x40", *_call(recipe),
        "success:", f"movs r0,#{VERIFIED}", "out:", "pop {r4,pc}",
        *(("warm_changed:", f"orr r3,r3,#{CPI_BLOCKED}", "strb r3,[r4,#6]",
           *unverified_status("warm_no_session"), *unlock,
           f"movs r0,#{INVALID}", "b out") if warm_pending else ()), ".ltorg",
    ])
