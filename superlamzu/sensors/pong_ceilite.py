"""PONG PAW3950 rate eligibility and native CE-lite recipe projection."""
from superlamzu.platforms.thumb import call
from superlamzu.targets.pong_zero import MOUSE

RATE = 0x2300C9C2
RATE_CALLBACK = 0x0E06E230
RATE_POINTER = 0x0E06DCDC
RATE_PREIMAGE = (RATE_CALLBACK | 1).to_bytes(4, "little")
CE_ROWS = (
    (5, 0x5F, 0x90, 0x80), (5, 0x6D, 0xB8, 0xA7),
    (9, 0x40, 0x01, 0x03), (9, 0x44, 0x88, 0x98),
    (9, 0x47, 0x00, 0x18), (9, 0x4F, 0x0C, 0x00),
    (9, 0x51, 0x04, 0x11), (9, 0x73, 0x0C, 0x0E),
)


def allocate_rows(builder):
    """Project the PONG m4v2 values onto the SUPER CE-lite whitelist."""
    data = bytes(value for row in CE_ROWS for value in row)
    return builder.alloc("pong_ceilite_rows", data, alignment=4), len(CE_ROWS)


def eligible_lines(out, rate_reg):
    """Turn a native rate byte into the 2/4K eligibility category."""
    return [
        f"movs {out},#0", f"cmp {rate_reg},#32", "it eq", f"moveq {out},#1",
        f"cmp {rate_reg},#64", "it eq", f"moveq {out},#1",
    ]


def install_rate_hook(builder, invalidate, enqueue):
    """Retire and optionally enqueue across the original rate work's category edge.

    Both callbacks take no arguments; invalidate returns whether work is due.
    The policy worker and GET must also compare the current category with the
    category of the snapshot, including before this observer has run.
    """
    if (builder.target.model, builder.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG CE-lite requires the PONG Mouse APP")
    if builder.image.get(RATE_POINTER, len(RATE_PREIMAGE)) != RATE_PREIMAGE:
        raise ValueError("PONG native rate callback preimage changed")
    entry = builder.code("pong_ceilite_rate_edge", [
        "push {r3-r7,lr}", f"ldr r4,={RATE:#x}", "ldrb r5,[r4]",
        *eligible_lines("r6", "r5"), *call(RATE_CALLBACK, target=MOUSE),
        "mov r7,r0", "ldrb r5,[r4]", *eligible_lines("r4", "r5"),
        "cmp r4,r6", "beq done", *call(invalidate, target=MOUSE), "cbz r0,done",
        *call(enqueue, target=MOUSE), "done:", "mov r0,r7", "pop {r3-r7,pc}", ".ltorg",
    ])
    builder.patch(RATE_POINTER, RATE_PREIMAGE, (entry | 1).to_bytes(4, "little"),
                  "observe PONG CE-lite native rate eligibility")
    return entry
