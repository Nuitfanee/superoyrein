"""PONG CPURAD compact Q1 and native EP81 request ownership."""

from superlamzu.builds.common import assemble
from superlamzu.platforms.thumb import absolute_jump
from superlamzu.radio import pong_receiver_native as native
from superlamzu.radio.pong_receiver_queues import guard_padding, lock, unlock
from superlamzu.targets.pong_zero import RECEIVER_CPURAD, RECEIVER_DELIVERY_SITES as PATCH_SITES

from .receiver_coalesce import install_compact

ram = native.receiver_runtime
MOTION_RING, NATIVE_PUT = native.USB_MOTION_RING, 0x0E0C436C
STAMP, MOTION_PUT_SITE = 0x0E0C4780, 0x0E0C3F44
FAST, PACED, EARLY_POP, WATCHDOG = 0x0E0C3970, 0x0E0C3A68, 0x0E0C3A98, 0x0E0C3D08
CLEAR_SUSPEND, CLEAR_CONFIG, BUS_EVENT = 0x0E0B1CF8, 0x0E0B2C8E, 0x0E0B2ECC
SOF, RESET_IRQ, ENQUEUE, COMPLETE = 0x0E0B7ACA, 0x0E0B7AE4, 0x0E0C00D4, 0x0E0C2D58
BUFFER, BUSY, APP_USB_STATE = 0x23006210, 0x2300627C, 0x230081F3
USB_WAKE, USB_CONTEXT, USB_DRIVER = 0x23004CAC, 0x23004DDC, 0x0E0C2A68
CLASS, CLASS_READY, NATIVE_SUBMIT = 0x23003904, 0x230035C6, 0x0E0C461C
USB_DONE = 0x230061E8
RETRY_SOFS = 8

# Q1 writes are 8-byte native motion or 16-byte application envelopes.
# Each aligned word below is in a different slot, beyond both payloads.
WAKE_EPOCH, CURSOR, RF_EPOCH, OWN_EPOCH, EPOCH, OWNER = (
    MOTION_RING + 25 * i + 22 for i in (3, 7, 11, 15, 19, 23)
)
RETRY = CURSOR + 1
WAKE_VALID = CURSOR + 2

_GUARDS = {
    native.USB_RING_INIT: bytes.fromhex("40f2752300215843034a13181154192259709a70da707047"),
    NATIVE_PUT: bytes.fromhex("2de9f84f91468b4601b112b90020bde8f88f40f2752303fb00f41d4d"),
    0x0E0C43C0: bytes.fromhex("1926a31d16fb0a304a46"),
    0x0E0C3F50: bytes.fromhex("bde8084002f01ab90b4b082201209847"),
    0x0E0C3A26: bytes.fromhex("fff7a3ff"),
    0x0E0C4042: bytes.fromhex(
        "33681022cdf8023073686946cdf8063003238df800300a2301208df80e300e4b98470028"),
    0x0E0C409C: bytes.fromhex("51140023"),
    0x0E0C47CE: bytes.fromhex("574b984730460ab0"),
    0x0E0C4806: bytes.fromhex("494d02a8cdf80a30a847092c"),
    0x0E0C492C: bytes.fromhex("29100023"),
    0x0E0C447C: bytes.fromhex("10b5eff31181602383f31288"),
    NATIVE_SUBMIT: bytes.fromhex("38b5144b0c461b78022b03d1124d95f85a304bb9"),
    0x0E0C4670: bytes.fromhex("f38100236c3500237c62002310620023"),
    0x0E0C61CC: bytes.fromhex("5ff800f09ff50b0e"),
    0x0E0C00C6: bytes.fromhex("38b50c46036911462046d3f8ac50"),
    0x0E0C00D8: bytes.fromhex("237d9b0711d4"),
    0x0E0C1D62: bytes.fromhex("4046c8f80030efe7"),
    0x0E0C1D6A: bytes.fromhex("2a68032a10d80160616839b9c4e90000"),
    0x0E0BF3E4: bytes.fromhex("daf818304bb1304661699847"),
    0x0E0BF7B2: bytes.fromhex("c1f81e201846d4f8982001a99047"),
    0x0E0C2FB4: bytes.fromhex("53fe0b0ec7000c0ee7090c0eb1090c0e"),
}


def native_guards(image):
    native.guard(image, _GUARDS | PATCH_SITES, "USB delivery")
    for address in (WAKE_EPOCH, CURSOR, RF_EPOCH, OWN_EPOCH, EPOCH, OWNER):
        guard_padding(image, range(address, address + 4), "compact USB Q1")
        assert address % 4 == 0 and (address - MOTION_RING) % 25 == 22


def _ready(builder):
    return builder.code("pong_receiver_usb_ready", [
        f"ldr r0,={native.USB_BLOCKED:#x}", "ldr r0,[r0]", "cbnz r0,no",
        f"ldr r0,={APP_USB_STATE:#x}", "ldrb r0,[r0]", "cmp r0,#2", "bne no",
        f"ldr r0,={CLASS_READY:#x}", "ldrb r0,[r0]", "cbz r0,no",
        f"ldr r0,={USB_CONTEXT:#x}", "ldrb.w r1,[r0,#112]", "and r1,r1,#7", "cmp r1,#3", "bne no",
        "ldr r0,[r0,#24]", "cbz r0,no", "ldr r0,[r0,#16]", "cbz r0,no",
        "ldr.w r1,[r0,#160]", "and r1,r1,#3", "cmp r1,#3", "bne no",
        "ldr.w r1,[r0,#172]", "cbz r1,no", "ldrb.w r1,[r1,#874]", "tst r1,#16", "bne no",
        "ldr r0,[r0,#68]", "cbz r0,no", "ldrb r1,[r0,#20]",
        "and r1,r1,#17", "cmp r1,#1", "bne no", "ldr r0,[r0]", "cbnz r0,no",
        "movs r0,#1", "bx lr", "no:", "movs r0,#0", "bx lr", ".ltorg",
    ])


def _pump(builder, ready):
    return builder.code("pong_receiver_usb_pump", [
        "push.w {r4-r8,lr}", f"ldr r4,={CURSOR:#x}", f"ldr r5,={MOTION_RING:#x}",
        f"ldr r7,={BUSY:#x}", f"ldr r8,={OWNER:#x}", *lock(6),
        "cbz r0,claim",
        "ldrb r0,[r4,#2]", "cbz r0,claim", "movs r0,#0", "strb r0,[r4,#2]",
        f"ldr r0,={WAKE_EPOCH:#x}", "ldr r0,[r0]", f"ldr r1,={EPOCH:#x}", "ldr r1,[r1]",
        "cmp r0,r1", "bne.w refused",
        "claim:", "ldr r0,[r8]", "cmp r0,#0", "bne refused", "ldr r0,[r7]", "cbnz r0,refused",
        "ldrb r1,[r5]", "ldrb r2,[r5,#1]", "cmp r1,r2", "beq empty",
        "ldrh r0,[r5,#2]", "movw r1,#0x1919", "cmp r0,r1", "bne refused",
        f"bl #{ready:#x}", "cbz r0,retry", "ldrb r0,[r5,#1]", "cmp r0,#25", "bhs refused",
        "strb r0,[r4]", "movs r1,#25", "mla r0,r1,r0,r5",
        "ldrb r1,[r0,#4]", "cmp r1,#8", "beq compact",
        "cmp r1,#16", "bne refused", "ldrh r1,[r0,#6]", "cmp r1,#3", "bne refused",
        "adds r0,#2", "compact:", "adds r0,#6", "movs r1,#8",
        # Reset invalidates this generation but leaves the pending claim to
        # its caller until native submission commits or returns an error.
        f"ldr r2,={EPOCH:#x}", "ldr r2,[r2]", f"ldr r3,={OWN_EPOCH:#x}", "str r2,[r3]",
        "movs r2,#1", "str r2,[r7]", "str r2,[r8]", unlock(6),
        f"ldr r3,={ram(NATIVE_SUBMIT) | 1:#x}", "blx r3", "cbz r0,done",
        *lock(6), "ldr r0,[r8]", "cmp r0,#1", "bne refused",
        "movs r0,#0", "str r0,[r7]", "str r0,[r8]",
        "retry:", "ldrb r0,[r4,#1]", "cbnz r0,refused", f"movs r0,#{RETRY_SOFS}", "b save",
        "empty:", "movs r0,#0", "save:", "strb r0,[r4,#1]",
        "refused:", unlock(6), "movs r0,#255", "done:", "pop.w {r4-r8,pc}", ".ltorg",
    ])


def _wake(builder, ready):
    # The stock binary wake has no payload. Carry this wake's generation
    # separately when claiming an empty semaphore, leaving native wakes alone.
    return builder.code("pong_receiver_usb_wake", [
        "push {r4-r6,lr}", "mov r4,r0", f"ldr r5,={USB_WAKE:#x}", *lock(6),
        f"ldr r0,={EPOCH:#x}", "ldr r0,[r0]", "cmp r0,r4", "bne out",
        f"ldr r0,={OWNER:#x}", "ldr r0,[r0]", "cbnz r0,out",
        f"ldr r0,={BUSY:#x}", "ldr r0,[r0]", "cbnz r0,out",
        f"ldr r0,={MOTION_RING:#x}", "ldrb r1,[r0]", "ldrb r0,[r0,#1]", "cmp r0,r1", "beq out",
        f"bl #{ready:#x}", "cbz r0,out", "ldr r0,[r5,#8]", "cbnz r0,out",
        f"ldr r0,={WAKE_EPOCH:#x}", "str r4,[r0]", f"ldr r0,={WAKE_VALID:#x}", "movs r1,#1", "strb r1,[r0]",
        unlock(6), "mov r0,r5", "pop.w {r4-r6,lr}", f"b.w #{native.WAKE:#x}",
        "out:", unlock(6), "pop {r4-r6,pc}", ".ltorg",
    ])


def _lifecycle(builder, ready, pump):
    wake = _wake(builder, ready)
    enqueue = builder.code("pong_receiver_usb_commit", [
        "ldrb r2,[r1,#24]", "cmp r2,#0x81", "bne native", "ldrh r2,[r1,#16]",
        "cmp r2,#8", "bne native", "ldr r2,[r1,#20]", f"ldr r3,={BUFFER:#x}",
        "cmp r2,r3", "bne native", "push {r4-r6,lr}", *lock(6),
        f"ldr r4,={OWNER:#x}", "ldr r3,[r4]", "cmp r3,#1", "bne unowned",
        f"ldr r2,={EPOCH:#x}", "ldr r2,[r2]", f"ldr r3,={OWN_EPOCH:#x}", "ldr r3,[r3]",
        "cmp r2,r3", "bne rejected",
        f"ldr r2,={APP_USB_STATE:#x}", "ldrb r2,[r2]", "cmp r2,#2", "bne rejected",
        "ldrb r2,[r0,#20]", "and r2,r2,#17", "cmp r2,#1", "bne rejected",
        # Replay only the stock non-waiter, empty-list append (C1D62/C1D76).
        # The epoch check and link are indivisible; no allocator, scheduler
        # or USB notification runs in this masked interval.
        "ldrd r2,r3,[r0]", "orrs r2,r3", "bne rejected",
        "add.w r5,r0,#8", "ldrd r2,r3,[r5]", "cmp r2,r5", "bne rejected",
        "cmp r3,r5", "bne rejected",
        "movs r2,#0", "str r2,[r1]", "strd r1,r1,[r0]", "str r1,[r4]",
        f"ldr r2,={BUFFER:#x}", "ldrb r2,[r2]", "and r2,r2,#31", "ldr r3,=0x2300751f", "strb r2,[r3]",
        unlock(6), "pop {r4-r6,pc}",
        "unowned:", unlock(6), "pop.w {r4-r6,lr}", "native:", "b.w #0x0e0bf75e",
        # C00C6 ignores the list helper's return value. Return directly
        # through its own frame so the native caller frees the request and
        # no pending endpoint or driver wake is published for it.
        "rejected:", unlock(6), "pop.w {r4-r6,lr}", "mvn r0,#10", "pop {r3-r5,pc}", ".ltorg",
    ])
    complete = builder.code("pong_receiver_usb_complete", [
        "push {r4-r7,lr}", "sub sp,#4", f"ldr r5,={CURSOR:#x}", *lock(6),
        f"ldr r2,={USB_DONE:#x}", "ldr r0,[r2]", "adds r0,#1", "str r0,[r2]",
        f"ldr r7,={OWNER:#x}", "ldr r0,[r7]", "cmp r0,r4", "bne foreign",
        "movs r1,#0", "str r1,[r7]", f"ldr r7,={BUSY:#x}", "str r1,[r7]",
        "ldr r3,[r4,#30]", "cbnz r3,failed", "ldrh r0,[r4,#16]", "cbnz r0,failed",
        f"ldr r0,={EPOCH:#x}", "ldr r0,[r0]", f"ldr r1,={OWN_EPOCH:#x}", "ldr r1,[r1]",
        "cmp r0,r1", "bne failed", f"ldr r1,={MOTION_RING:#x}",
        "ldrb r2,[r1,#1]", "ldrb r0,[r5]", "cmp r0,r2", "bne failed",
        "movs r0,#0", "strb r0,[r5,#1]", "movs r0,#1",
        f"ldr r3,={ram(0x0E0C447C) | 1:#x}", "blx r3", unlock(6),
        "ldr r0,=0x23003aad", "ldrb r0,[r0]", "cmp r0,#128", "bne notify",
        "movs r0,#0", f"bl #{pump:#x}", "b out", "notify:", f"ldr r0,={EPOCH:#x}", "ldr r0,[r0]",
        f"bl #{wake:#x}", "b out",
        "failed:", "ldrb r0,[r5,#1]", "cbnz r0,unlock",
        f"movs r0,#{RETRY_SOFS}", "strb r0,[r5,#1]", "cmn r3,#111", "bne unlock",
        f"ldr r0,={OWN_EPOCH:#x}", "ldr r0,[r0]", unlock(6), f"bl #{wake:#x}", "b out",
        "foreign:", "cbnz r0,unlock", f"ldr r2,={BUFFER:#x}", "cmp r1,r2", "bne unlock",
        f"ldr r2,={BUSY:#x}", "str r0,[r2]",  # Native non-queue startup owns the same buffer.
        "unlock:", unlock(6), "out:", "add sp,#4", "pop {r4-r7,pc}", ".ltorg",
    ])
    clear = builder.code("pong_receiver_usb_busy_clear", [
        "push {r4,lr}", *lock(4), f"ldr r2,={OWNER:#x}", "ldr r2,[r2]", "cbnz r2,out",
        "bl #0x0e0bcc20", "out:", unlock(4), "pop {r4,pc}", ".ltorg",
    ])
    configure = builder.code("pong_receiver_usb_configure_hold", [
        "push {r2,r3,r4,lr}", "mov r0,r3", f"bl #{clear:#x}", "pop {r2,r3,r4,pc}",
    ])
    watchdog = builder.code("pong_receiver_usb_watchdog_hold", [
        "push {r4,lr}", "movs r0,#0", "strh r0,[r2]", f"ldr r0,={BUSY:#x}",
        f"bl #{clear:#x}", "pop.w {r4,lr}", f"ldr.w pc,={ram(WATCHDOG+8) | 1:#x}", ".ltorg",
    ])
    invalidate = builder.code("pong_receiver_usb_generation", [
        "push {r2-r4,lr}", *lock(4), f"ldr r2,={EPOCH:#x}", "ldr r3,[r2]",
        "adds r3,#1", "str r3,[r2]", f"ldr r2,={RETRY:#x}", f"movs r3,#{RETRY_SOFS}",
        "strb r3,[r2]", unlock(4), "pop {r2-r4,pc}", ".ltorg",
    ])
    notify = builder.code("pong_receiver_usb_notify", [
        "ldrb r2,[r1]", "cmp r2,#2", "beq resume", "cmp r2,#1", "beq stop", "cmp r2,#4", "bne native",
        "stop:", "push {r2,lr}", f"bl #{invalidate:#x}", "pop.w {r2,lr}",
        "native:", "b.w #0x0e0b2b34",
        "resume:", "push {r0-r2,r4,r5,lr}", f"ldr r4,={EPOCH:#x}", "ldr r4,[r4]",
        f"ldr r3,={APP_USB_STATE:#x}", "ldrb r5,[r3]", "bl #0x0e0b2b34", "str r0,[sp]",
        "cmp r5,#3", "bne out", "mov r0,r4", f"bl #{wake:#x}",
        "out:", "pop {r0-r2,r4,r5,pc}", ".ltorg",
    ])
    reset = builder.code("pong_receiver_usb_irq_reset", [
        "push {r0-r3,r4,lr}", f"bl #{invalidate:#x}", "pop.w {r0-r3,r4,lr}", "b.w #0x0e0bff48",
    ])
    retry = builder.code("pong_receiver_usb_retry", [
        "push {r4-r6,lr}", f"ldr r4,={RETRY:#x}", *lock(6),
        "ldrb r5,[r4]", "cbz r5,out", f"ldr r0,={OWNER:#x}", "ldr r0,[r0]", "cbnz r0,out",
        f"ldr r0,={MOTION_RING:#x}", "ldrb r1,[r0]", "ldrb r0,[r0,#1]", "cmp r0,r1", "beq empty",
        f"bl #{ready:#x}", "cbz r0,out", "subs r5,#1", "strb r5,[r4]", "bne out",
        f"movs r5,#{RETRY_SOFS}", "strb r5,[r4]", f"ldr r0,={EPOCH:#x}", "ldr r0,[r0]",
        unlock(6), "pop.w {r4-r6,lr}", f"b.w #{wake:#x}",
        "empty:", "movs r0,#0", "strb r0,[r4]", "out:", unlock(6), "pop {r4-r6,pc}", ".ltorg",
    ])
    sof = builder.code("pong_receiver_usb_sof_retry", [
        "push {r0-r4,lr}", "mrs r4,apsr", f"bl #{retry:#x}", "msr apsr_nzcvq,r4",
        "pop.w {r0-r4,lr}", "ldr.w r3,[r2,#0x98]", "bx lr",
    ])
    return dict(enqueue=enqueue, complete=complete, suspend=clear, configure=configure, notify=notify,
                sof=sof, reset=reset, watchdog=watchdog, wake=wake)


def hook_bytes(entries):
    def jump(site, key):
        return absolute_jump(entries[key], ram(site), len(PATCH_SITES[site]))

    def branch(site, key):
        return assemble(f"bl #{entries[key]:#x}", site)

    return {
        STAMP: jump(STAMP, "stamp"),
        MOTION_PUT_SITE: jump(MOTION_PUT_SITE, "entry"),
        FAST: jump(FAST, "fast"),
        PACED: jump(PACED, "worker"),
        EARLY_POP: b"\x00\xbf" * 2,
        WATCHDOG: jump(WATCHDOG, "watchdog"),
        CLEAR_SUSPEND: branch(CLEAR_SUSPEND, "suspend"),
        CLEAR_CONFIG: branch(CLEAR_CONFIG, "configure") + b"\x00\xbf" * 4,
        BUS_EVENT: (entries["notify"] | 1).to_bytes(4, "little"),
        SOF: assemble(("str r4,[sp,#52]", f"bl #{entries['sof']:#x}"), SOF),
        RESET_IRQ: branch(RESET_IRQ, "reset"),
        ENQUEUE: branch(ENQUEUE, "enqueue"),
        COMPLETE: (entries["complete"] | 1).to_bytes(4, "little"),
    }


def install(builder):
    if (builder.target.model, builder.target.role) != (RECEIVER_CPURAD.model, RECEIVER_CPURAD.role):
        raise ValueError("PONG USB delivery requires the CPURAD role")
    native_guards(builder.image)
    if builder.extension_range is None:
        builder.prepare()
    merge = install_compact(builder, target="pong_zero", ring=MOTION_RING, guards=_GUARDS,
                            flash_source=builder.target.flash_source, epoch=RF_EPOCH)
    # r10 is a preserved decoder local, initialized before the RX pop. Only
    # its type-2 callback uses this stamp; other decoder types overwrite it.
    stamp = builder.code("pong_receiver_rf_stamp", [
        "add r0,sp,#4", "str r3,[sp,#4]", f"ldr r1,={RF_EPOCH:#x}", "ldr r10,[r1]",
        f"ldr r3,={ram(native.RX_POP) | 1:#x}", "blx r3",
        f"ldr.w pc,={ram(STAMP+8) | 1:#x}", ".ltorg",
    ])
    native_callers = (ram(0x0E0C47D2) | 1, ram(0x0E0C4810) | 1, ram(0x0E0C4826) | 1)
    admit = builder.code("pong_receiver_motion_put", [
        # Keep an already admitted motion report during a USB-only pause.
        # RF ingress owns backpressure; RF reinitialization owns staleness.
        "push {r3,lr}", "push.w {r4-r6,r10,lr}", "sub sp,#4", "mov r4,r0", "mov r0,lr",
        f"ldr r1,={native_callers[0]:#x}", "cmp r0,r1", "beq stamp",
        f"ldr r1,={native_callers[1]:#x}", "cmp r0,r1", "beq stamp",
        f"ldr r1,={native_callers[2]:#x}", "cmp r0,r1", "beq stamp",
        f"ldr r0,={RF_EPOCH:#x}", "ldr r10,[r0]",
        "stamp:", "mov r0,r4", f"bl #{merge:#x}", "cbnz r0,out",
        *lock(6), f"ldr r0,={RF_EPOCH:#x}", "ldr r0,[r0]", "cmp r10,r0", "bne stale",
        "mov r1,r4", "movs r2,#8", "movs r0,#1",
        f"ldr r3,={ram(NATIVE_PUT) | 1:#x}", "blx r3", "b unlock",
        "stale:", "movs r0,#0", "unlock:", unlock(6),
        "out:", "add sp,#4", "pop.w {r4-r6,r10,lr}", f"ldr.w pc,={ram(0x0E0C3F60) | 1:#x}", ".ltorg",
    ])
    ready = _ready(builder)
    pump = _pump(builder, ready)
    fast = builder.code("pong_receiver_usb_fast", [
        f"ldr r0,={ram(0x0E0C3A2A) | 1:#x}", "cmp lr,r0", "ite eq", "moveq r0,#1", "movne r0,#0",
        f"b.w #{pump:#x}", ".ltorg",
    ])
    worker = builder.code("pong_receiver_usb_report_thread", [
        "movs r0,#1", f"bl #{pump:#x}", "cmp r0,#0", "bne retry", f"ldr.w pc,={ram(PACED+8) | 1:#x}",
        "retry:", f"ldr.w pc,={ram(0x0E0C39FC) | 1:#x}", ".ltorg",
    ])
    entries = dict(entry=admit, stamp=stamp, merge=merge, site=MOTION_PUT_SITE, ring=MOTION_RING,
                   worker=worker, ready=ready, pump=pump, fast=fast, queued_minimum=2, oldest_immutable=True,
                   retry_sofs=RETRY_SOFS, **_lifecycle(builder, ready, pump))
    for address, data in hook_bytes(entries).items():
        builder.patch(address, PATCH_SITES[address], data, "PONG CPURAD owned and coalesced EP81 delivery")
    builder.pong_usb_epoch = RF_EPOCH
    return entries
