"""Mouse SLZ2 record using the PONG native MRAM and cold startup paths."""
from dataclasses import dataclass

from superlamzu.builds.common import assemble
from superlamzu.config import pong_saved, protocol as P, saved_v10_thumb
from superlamzu.delivery import pong_session
from superlamzu.platforms.thumb import addr, call, tail
from superlamzu.sensors import pong_fps, pong_recipe
from superlamzu.targets import pong_zero as T


STORAGE_OFFSET = 0x1A72B0
RECORD_SIZE = P.ADV_RECORD_BYTES
NATIVE_READ, NATIVE_WRITE = 0x0E0708B4, 0x0E0708D0
NATIVE_LOAD, LOAD_SITE = 0x0E070C20, 0x0E06CA02
_DRIVER_GUARDS = {
    NATIVE_READ: bytes.fromhex("30b4134604460448826815680a46ac46214630bc604700bfd054080e"),
    NATIVE_WRITE: bytes.fromhex("30b4134604460448826855680a46ac46214630bc604700bfd054080e"),
    0x0E0854D0: bytes.fromhex("0369080e000000009856080e6c730023"),
    0x0E085698: bytes.fromhex("ab1b080ed11b080e"),
    0x0E081BAA: bytes.fromhex("b1f5001f104608b51a4609d2c1f500139a4205d801f1606103f0a2f80020"),
    0x0E081BD0: bytes.fromhex("0846b0f5001f114610b51a4610d2c0f500139a420cd800f1606042ea0004"),
    0x0E0709F4: bytes.fromhex("fff76cfffff740ffc08000231058080e00701a00"),
    NATIVE_LOAD: bytes.fromhex("f8b53a4cfff744ff50222146"),
}
VERSION, FORMAT_MARKER = pong_saved.VERSION, pong_saved.MARKER
MRS7, MSR7 = ".hword 0xf3ef,0x8710", ".hword 0xf387,0x8810"


@dataclass(frozen=True)
class NativeSavedLayout:
    target: T.NativeImage
    read: int
    write: int
    load: int
    load_site: int
    load_original: bytes
    guards: dict[int, bytes]


NATIVE_SAVED_LAYOUT = NativeSavedLayout(
    T.MOUSE, NATIVE_READ, NATIVE_WRITE, NATIVE_LOAD, LOAD_SITE,
    T.MOUSE_SAVED_SITES[LOAD_SITE], _DRIVER_GUARDS,
)


def _read(builder, layout):
    # r0 = aligned destination. Use the same read API as the native profiles.
    return builder.code("pong_saved_read", [
        "mov r1,r0", *addr("r0", STORAGE_OFFSET), f"movs r2,#{RECORD_SIZE}",
        *tail(layout.read, target=layout.target),
    ])


def _commit(builder, read, layout):
    # The caller validates the exact 16 bytes before entering this function.
    return builder.code("pong_saved_commit", [
        "push {r4,lr}", "mov r4,r0", "sub sp,#16", "mov r1,r4",
        *addr("r0", STORAGE_OFFSET), f"movs r2,#{RECORD_SIZE}", *call(layout.write, target=layout.target),
        "cbnz r0,bad", "mov r0,sp", *call(read, target=layout.target), "cbnz r0,bad",
        "mov r1,sp", "movs r2,#4",
        "compare:", "ldr r0,[r4],#4", "ldr r3,[r1],#4", "cmp r0,r3", "bne bad",
        "subs r2,#1", "bne compare", "movs r0,#1", "b out",
        "bad:", "movs r0,#0", "out:", "add sp,#16", "pop {r4,pc}",
    ])


def _validate(builder):
    # Byte 11 distinguishes a deliberate recipe selection from old defaults.
    return builder.code("pong_saved_validate", [
        "ldr r1,[r0]", *addr("r2", int.from_bytes(P.ADV_MAGIC, "little")),
        "cmp r1,r2", "bne bad", "ldrb r1,[r0,#4]", f"cmp r1,#{VERSION}", "bne bad",
        "ldrh r1,[r0,#12]", "cmp r1,#0", "bne bad",
        "ldrb r1,[r0,#11]", "ldrb r2,[r0,#7]", f"cmp r1,#{FORMAT_MARKER}", "bne legacy",
        f"tst r2,#{0xff ^ pong_saved.DOWNSHIFT}", "bne bad",
        "ldrb r1,[r0,#5]", *pong_recipe.valid_effect_lines("r1", "r3", "bad"), "b fps",
        "legacy:", f"tst r1,#{0xff ^ pong_saved.LEGACY_FLAGS}", "bne bad",
        f"tst r2,#{0xff ^ pong_saved.LEGACY_CONTROL}", "bne bad",
        "ldrb r1,[r0,#5]", "cbnz r1,bad",
        "fps:", "ldrb r1,[r0,#6]", "cbz r1,checksum",
        f"cmp r1,#{P.CUSTOM_FPS_ID}", "bne bad",
        "ldrb r1,[r0,#8]", "cbz r1,bad", "ldrb r1,[r0,#10]", "cbz r1,bad",
        "ldrb r2,[r0,#9]", "cmp r2,r1", "blo bad",
        "checksum:", *saved_v10_thumb.checksum_lines(), "ldrh r1,[r0,#14]", "cmp r1,r2", "bne bad",
        "movs r0,#1", "bx lr", "bad:", "movs r0,#0", "bx lr",
    ])


def _snapshot(builder, recipe, session_lookup):
    # Capture only requested values. Keep the native driver and checksum outside PRIMASK.
    return builder.code("pong_saved_snapshot", [
        "push {r4-r7,lr}", "mov r4,r0",
        *addr("r0", int.from_bytes(P.ADV_MAGIC, "little")), "str r0,[r4]",
        "movs r0,#0", "str r0,[r4,#4]", "str r0,[r4,#8]", "str r0,[r4,#12]",
        MRS7, "cpsid i", *session_lookup("r5"), "beq unavailable",
        *addr("r2", recipe["state"]), f"ldrb r0,[r2,#{recipe['effect_offset']}]", "strb r0,[r4,#5]",
        f"ldrb r0,[r2,#{recipe['control_offset']}]",
        "lsls r0,#2", "strb r0,[r4,#7]",
        f"ldrb r0,[r5,#{pong_fps.REQUESTED}]", "strb r0,[r4,#6]",
        f"ldrb r0,[r5,#{pong_fps.WANTED}]", "strb r0,[r4,#8]",
        f"ldrh r0,[r5,#{pong_fps.WANTED + 1}]", "strb r0,[r4,#9]",
        "lsrs r0,#8", "strb r0,[r4,#10]",
        MSR7, f"movs r0,#{VERSION}", "strb r0,[r4,#4]", f"movs r0,#{FORMAT_MARKER}",
        "strb r0,[r4,#11]", "mov r0,r4",
        *saved_v10_thumb.checksum_lines(), "strh r2,[r4,#14]", "movs r0,#1", "pop {r4-r7,pc}",
        "unavailable:", MSR7, "movs r0,#0", "pop {r4-r7,pc}",
    ])


def _command(builder, read, validate, snapshot, commit, layout):
    return builder.code("pong_saved_command", [
        "push {r4,lr}", "sub sp,#16", "mov r4,r0", "ldrb r0,[r4,#6]", "cmp r0,#0", "bne.w bad",
        "ldrb r0,[r4,#5]", "ldrb r3,[r4,#3]", f"cmp r0,#{P.GET}", "beq get",
        f"cmp r0,#{P.SET}", "bne bad", "ldrb r0,[r4,#8]", "cmp r0,#1", "beq save",
        "cmp r0,#2", "bne bad", "cmp r3,#19", "bne bad",
        "add r1,r4,#9", "mov r2,sp", f"movs r3,#{RECORD_SIZE}",
        "restore:", "ldrb r0,[r1],#1", "strb r0,[r2],#1", "subs r3,#1", "bne restore", "b verify",
        "save:", "cmp r3,#3", "bne bad", "mov r0,sp", *call(snapshot, target=layout.target), "cbz r0,bad",
        "verify:", "mov r0,sp", *call(validate, target=layout.target), "cbz r0,bad", "mov r0,sp",
        *call(commit, target=layout.target),
        "cbz r0,bad", "b reply",
        "get:", "cmp r3,#2", "bne bad", "mov r0,sp", *call(read, target=layout.target), "cbnz r0,bad",
        "mov r0,sp", *call(validate, target=layout.target),
        "reply:", "strb r0,[r4,#8]", "mov r1,sp", "add r2,r4,#9", f"movs r3,#{RECORD_SIZE}",
        "copy:", "ldrb r0,[r1],#1", "strb r0,[r2],#1", "subs r3,#1", "bne copy",
        "movs r0,#19", "b out", "bad:", "movs r0,#0", "out:", "add sp,#16", "pop {r4,pc}",
    ])


def _cold(builder, read, validate, ensure, recipe, layout):
    # The main thread has loaded profiles but has yet to start transport or the PAW worker.
    # Publish requests only. Native SPI, timer and RF gates still qualify actual use.
    return builder.code("pong_saved_cold", [
        "push {r4-r7,lr}", "sub sp,#20", *call(layout.load, target=layout.target), "mov r4,r0",
        "mov r0,sp", *call(read, target=layout.target), "cmp r0,#0", "bne out",
        "mov r0,sp", *call(validate, target=layout.target), "cmp r0,#0", "beq.w out",
        *call(ensure, target=layout.target), "mov r5,r0", "cmp r5,#0", "beq.w out",
        MRS7, "cpsid i", "movs r0,#0", "ldrb r2,[sp,#11]", f"cmp r2,#{FORMAT_MARKER}",
        "itt eq", "ldrbeq r0,[sp,#7]", "lsreq r0,r0,#2",
        *addr("r1", recipe["state"]), f"strb r0,[r1,#{recipe['control_offset']}]",
        "ldrb r2,[sp,#5]", f"strb r2,[r1,#{recipe['effect_offset']}]",
        "orrs r0,r2", "it ne", f"movne r0,#{pong_recipe.PENDING}", f"strb r0,[r1,#{pong_recipe.STATUS}]",
        "ldrb r0,[sp,#6]", f"strb r0,[r5,#{pong_fps.REQUESTED}]",
        "ldrb r0,[sp,#8]", f"strb r0,[r5,#{pong_fps.WANTED}]",
        "ldrb r0,[sp,#9]", "ldrb r1,[sp,#10]", "orr r0,r0,r1,lsl #8",
        f"strh r0,[r5,#{pong_fps.WANTED + 1}]",
        MSR7, "out:", "mov r0,r4", "add sp,#20", "pop {r4-r7,pc}",
    ])


def install(builder, *, timing, recipe, layout=NATIVE_SAVED_LAYOUT, session_lookup=pong_session.lookup):
    if (builder.target.model, builder.target.role) != (T.MOUSE.model, T.MOUSE.role):
        raise ValueError("PONG Mouse SLZ2 requires the Mouse APP")
    if not (timing and recipe and recipe["supported"] == 0x0F):
        raise ValueError("PONG Mouse SLZ2 requires FPS and the four-field recipe owner")
    for address, original in layout.guards.items():
        if any(builder.image.mem.get(address + i) != value for i, value in enumerate(original)):
            raise ValueError(f"PONG Mouse storage preimage changed at {address:#x}")
    builder.check_mram_record(STORAGE_OFFSET, RECORD_SIZE)
    validate = _validate(builder)
    read = _read(builder, layout)
    commit = _commit(builder, read, layout)
    snapshot = _snapshot(builder, recipe, session_lookup)
    command = _command(builder, read, validate, snapshot, commit, layout)
    cold = _cold(builder, read, validate, builder.session["ensure"], recipe, layout)
    builder.patch(layout.load_site, layout.load_original, assemble(f"bl #{cold:#x}", layout.load_site),
                  "load validated Mouse SLZ2 after PONG native profiles at cold startup")
    return dict(operation=P.SAVE_ADVANCED, storage_offset=STORAGE_OFFSET, storage_bytes=RECORD_SIZE,
                read=read, commit=commit, snapshot=snapshot, validate=validate, command=command,
                cold=cold, load_site=layout.load_site, version=VERSION, format_marker=FORMAT_MARKER,
                legacy_restore=["fps"], restore="cold-start",
                fields=["fps", "landing", "high_dpi", "deadzone", "downshift"])


def handler(metadata, *, target=T.MOUSE):
    return P.SAVE_ADVANCED, "saved", [
        "saved:", "mov r0,r4", *call(metadata["command"], target=target), "cmp r0,#0", "beq.w bad",
        "strb r0,[r4,#3]", "pop {r0-r4,pc}",
    ]
