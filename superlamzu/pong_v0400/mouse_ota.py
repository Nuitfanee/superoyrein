"""Adapt the shared PONG OTA worker to the .04.00 Mouse's native queues and MRAM."""

from struct import pack

from superlamzu.builds.common import assemble
from superlamzu.platforms.thumb import absolute_jump, call
from superlamzu.updates import ota_digest, ota_install, ota_mouse, ota_protocol as wire, pong_ota

from . import mouse_native as n, mouse_session


DRIVER, DEVICE, RESTART = 0x0E081EEC, 0x0E085850, 0x0E06E850
DRIVER_GUARDS = {
    0x0E070B30: bytes.fromhex("30b4134604460448826815680a46ac46214630bc604700bf5058080e"),
    0x0E070B4C: bytes.fromhex("30b4134604460448826855680a46ac46214630bc604700bf5058080e"),
    DEVICE: bytes.fromhex("4b6c080e00000000185a080e7c560023"),
    0x0E085A18: bytes.fromhex("c71e080eed1e080e"),
    0x0E081EC6: bytes.fromhex("b1f5001f104608b51a4609d2c1f500139a4205d801f1606103f097f80020"),
    DRIVER: bytes.fromhex("0846b0f5001f114610b51a4610d2c0f500139a420cd800f1606042ea000414f0"),
}
_RESTART_GUARD = bytes.fromhex("bff34f8f0549064bca6802f4e0621343cb60bff34f8f00bffde700bf")
OWNER = ota_mouse.PONG_SESSION_OFFSET
HANDOFF_TIMEOUT_US = 1_500_000


def _require_bytes(image, expected):
    for address, value in expected.items():
        if image.get(address, len(value)) != value:
            raise ValueError(f"PONG .04.00 OTA native anchor mismatch at {address:#x}")


def _query(builder):
    target = builder.target
    limit = builder.extension_range[1] - target.BASE
    length = builder.alloc("ota_image_len", bytes(4), alignment=4)
    return dict(operation=wire.OP, base=target.BASE, limit=limit, length_address=length,
                pid=0x0085, capabilities=wire.mouse_capabilities(limit, universal=True))


def _storage(builder, query):
    target = builder.target
    slots = ota_install.H20Storage(target.BASE, ota_install.P_SECONDARY, ota_install.P_SPAN,
                                   ota_install.P_STATE, query["limit"])
    if (target.BASE != ota_install.P_PRIMARY or slots.prefix != ota_install.P_CAPACITY
            or not builder.image.end <= target.BASE + slots.prefix):
        raise ValueError("PONG .04.00 OTA APP extent and native slot geometry disagree")
    slots.validate()
    owners = builder.factory_data_ranges[target.role]
    for start, size in ((slots.primary, slots.span), (slots.secondary, slots.span), (slots.state, 32)):
        lo, hi = start - slots.app_base, start + size - slots.app_base
        if any(lo < end and base < hi for base, end in owners):
            raise ValueError("PONG .04.00 OTA slot overlaps factory data")
    for start, size in ((slots.secondary, slots.span), (slots.state, 32)):
        builder.check_mram_record(start - slots.app_base, size)
    _require_bytes(builder.image, {**DRIVER_GUARDS, RESTART: _RESTART_GUARD,
                                   target.BASE: pack("<II", target.SP, target.RESET)})
    write = builder.code("ota_pong_native_write", [
        "mov r3,r2", "mov r2,r1", "mov r1,r0", f"ldr r0,={DEVICE:#x}",
        f"b.w #{DRIVER:#x}", ".ltorg",
    ])
    return ota_install._h20_direct(builder, slots, write=write, restart=RESTART)


def _q5_guards(builder):
    _require_bytes(builder.image, {
        n.Q5_ACK_SITE + 8: bytes.fromhex("84f8863194f84701531c434013f0010314d1"),
        0x0E088D64: bytes.fromhex("00f09efc2378404a013323702b782e70137001223b70"),
        0x0E088E64: bytes.fromhex("bab00023bcb00023bdb00023bbb00023b9b00023"),
        0x0E0894C8: bytes.fromhex("38b5364d364928700120364b"),
    })
    ack_site, fast_site = n.Q5_ACK_SITE, n.FAST_STATUS_SITE
    # A valid reverse reply does not necessarily confirm the current uplink.
    # Q5 retains the frozen frame until the other end advances its PID.
    ack = builder.code("pong_q5_ack", [
        "push {r0,r2,r3,lr}", f"ldr r3,={n.OUTSTANDING:#x}", "ldrb r3,[r3]", "cmp r3,#5",
        "bne native", "ldrb r2,[r1]", "ldrb.w r0,[r4,#0x147]", "eors r2,r0", "tst r2,#1",
        "bne native", "pop.w {r0,r2,r3,lr}", f"ldr.w pc,={n.Q5_REVERSE | 1:#x}",
        "native:", "pop.w {r0,r2,r3,lr}", f"ldr r3,={n.ACK_SEEN:#x}", "strb r2,[r3]",
        "movs r3,#8", "ldrb r2,[r1]",
        f"ldr.w pc,={n.runtime(ack_site + len(n.OTA_SITES[ack_site])) | 1:#x}", ".ltorg",
    ])
    # The .04.00 short status path writes directly over the frozen prefix.
    # Its latch is already published; keep that path deferred while Q5 owns the prefix.
    fast = builder.code("pong_q5_defer_short_status", [
        "ldr.w r2,[r3,#0x520]", "cmp r2,#0", "bne defer",
        f"ldr r2,={n.OUTSTANDING:#x}", "ldrb r2,[r2]", "cmp r2,#5", "bne eligible",
        f"ldr r2,={n.RF_STATE:#x}", "ldrb r2,[r2]", "cmp r2,#4", "beq defer",
        "cmp r2,#6", "beq defer",
        "eligible:", "ldr r2,=0x2300a814", "ldr.w r4,[r1,#0x55c]",
        f"ldr.w pc,={n.runtime(fast_site + len(n.OTA_SITES[fast_site])) | 1:#x}",
        "defer:", f"ldr.w pc,={n.FAST_STATUS_RETURN | 1:#x}", ".ltorg",
    ])
    for site, entry in ((ack_site, ack), (fast_site, fast)):
        expected = n.OTA_SITES[site]
        builder.patch(site, expected, absolute_jump(entry, n.runtime(site), len(expected)),
                      "retain native Q5 replies until the receiver confirms their PID")
    return dict(ack=ack, fast_guard=fast, ack_site=ack_site, fast_site=fast_site)


def install(builder, session):
    target = builder.target
    if session != builder.session or session["bytes"] < OWNER + 4:
        raise ValueError("PONG .04.00 OTA requires the configured Mouse session")
    query = _query(builder)
    digest = ota_digest.install(builder, target)
    storage = _storage(builder, query)
    storage["write"] = ota_mouse._bound_write(builder, target, storage)
    code = ota_mouse.install_worker_image(builder, pong=True)
    settings = (
        storage["base"], storage["staging"], storage["span"], *ota_install.P_RAM,
        query["pid"], n.RADIO, n.TIMER020, n.GRTC, n.RF_LINK, n.TRANSPORT, n.WIRED,
        44, 40, storage["prepare"] | 1, storage["commit"] | 1, storage["write"] | 1,
        n.ALLOC | 1, digest | 1, query["length_address"], query["limit"], storage["restart"] | 1,
        ota_install.minimum_length(builder),
    )
    config = builder.alloc("ota_mouse_config", pack(f"<{len(settings)}I", *settings), alignment=4)
    ensure = session["ensure"]
    command = builder.code("ota_update_command", [
        "push {r4-r6,lr}", "mov r4,r0", *mouse_session.lookup("r1"), "bne owner",
        "ldrb r0,[r4,#8]", f"cmp r0,#{wire.ARM}", "bne scratch",
        *call(ensure, target=target), "cbz r0,bad", *mouse_session.lookup("r1"), "beq bad",
        "owner:", f"adds r1,#{OWNER}", f"ldr r0,={config:#x}", "mov r2,r4",
        *call(code["ota_command"], target=target), "pop {r4-r6,pc}",
        "scratch:", "sub sp,#8", "movs r0,#0", "str r0,[sp]", "mov r1,sp",
        f"ldr r0,={config:#x}", "mov r2,r4", *call(code["ota_command"], target=target),
        "add sp,#8", "pop {r4-r6,pc}", "bad:", "movs r0,#0", "pop {r4-r6,pc}", ".ltorg",
    ])
    ota_mouse._h20_relay(builder, n.RELAY, n.NATIVE_INGRESS, n.GRTC, patch=builder.patch)
    q5 = _q5_guards(builder)
    reply = ota_mouse._queue_reply(builder, target, queue=n.QUEUE5, send=n.CONFIG_SEND, grtc=n.GRTC,
                                  busy=n.MAILBOX_BUSY, lookup=mouse_session.lookup("r2"), offset=OWNER)
    wait = builder.code("ota_wait_radio", ("wfe", "bx lr"))
    resume = builder.code("ota_after_config_release", [
        "push {r4-r6,lr}", f"ldr r4,={n.QUEUE5:#x}", "ldrb r4,[r4,#2]",
        *call(n.CONFIG_UNLOCK, target=target), "mov r6,r0",
        *mouse_session.lookup("r1"), "beq done", f"ldr r5,[r1,#{OWNER}]", "cbz r5,done",
        "ldr r0,[r5]", f"cmp r0,#{ota_mouse.QUEUING}", "beq cancel",
        f"cmp r0,#{ota_mouse.PENDING}", "bne done",
        # The stock queue pops Q5 when it constructs a frame, before acknowledgement.
        "check:", f"ldr r0,={n.GRTC:#x}", "ldr r0,[r0]", "ldr r1,[r5,#4]", "subs r0,r1",
        f"ldr r1,={HANDOFF_TIMEOUT_US}", "cmp r0,r1", "bhs cancel",
        f"ldr r1,={n.TRANSPORT:#x}", "ldrb r0,[r1]", "cmp r0,#1", "bne cancel",
        f"ldr r1,={n.WIRED:#x}", "ldrb r0,[r1]", "cbnz r0,cancel",
        f"ldr r1,={n.RF_LINK:#x}", "ldrb r0,[r1]", "cbz r0,cancel",
        "ldrb r0,[r1,#1]", "cbz r0,cancel",
        f"ldr r1,={n.QUEUE5:#x}", "ldrb r0,[r1,#2]", "cmp r0,r4", "bne cancel",
        "ldrb r0,[r1,#1]", "cbz r0,sleep", "ldrb r0,[r1,#3]", "cmp r0,r4", "bne sleep",
        f"ldr r1,={n.PENDING:#x}", "ldrb r0,[r1]", "cmp r0,#5", "beq sleep",
        f"ldr r1,={n.ACTIVE:#x}", "ldrb r0,[r1]", "cmp r0,#5", "beq sleep",
        f"ldrb r0,[r1,#{n.ACTIVE_KIND - n.ACTIVE}]", "cmp r0,#5", "beq sleep",
        f"ldrb r0,[r1,#{n.OUTSTANDING - n.ACTIVE}]", "cmp r0,#5", "beq sleep",
        f"ldrb r0,[r1,#{n.ACK_SEEN - n.ACTIVE}]", "cmp r0,#1", "bne sleep",
        f"ldr r0,={config:#x}", "mov r1,r5", *call(code["ota_worker"], target=target), "b done",
        "sleep:", f"bl #{wait:#x}", "b check", "cancel:", "movs r0,#0", "str r0,[r5]",
        "done:", "mov r0,r6", "pop {r4-r6,pc}", ".ltorg",
    ])
    for site, entry, reason in (
        (n.CONFIG_REPLY_SITE, reply, "handoff OTA after native Q5 enqueues its reply"),
        (n.CONFIG_UNLOCK_SITE, resume, "wait for Q5 confirmation after releasing the config mutex"),
    ):
        builder.patch(site, n.OTA_SITES[site], assemble(f"bl #{entry:#x}", site), reason)
    update = dict(storage, operation=wire.OP, command=command, config=config,
                  owner_offset=OWNER, owner_bytes=4, frame=code["ota_frame"], take=code["ota_take"],
                  worker=code["ota_worker"], worker_command=code["ota_command"], hash=digest,
                  pid=query["pid"], length_address=query["length_address"], capacity=query["limit"],
                  transport=n.TRANSPORT, wired=n.WIRED, radio=n.RADIO, timer=n.TIMER020, grtc=n.GRTC,
                  radio_irq=44, timer_irq=40, native_write=DRIVER, native_device=DEVICE,
                  queue_reply=reply, reply_site=n.CONFIG_REPLY_SITE, queue_send=n.CONFIG_SEND,
                  resume=resume, resume_site=n.CONFIG_UNLOCK_SITE, wait_radio=wait,
                  handoff_timeout_us=HANDOFF_TIMEOUT_US, mutex_release=n.CONFIG_UNLOCK,
                  session_ensure=ensure, session_bytes=session["bytes"], q5=q5)
    builder.pong_ota = dict(query=query, update=update)
    return query, update


def finalize(builder, query):
    pong_ota.finalize_query(builder, query)
