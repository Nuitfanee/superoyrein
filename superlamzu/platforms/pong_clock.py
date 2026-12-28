"""PONG Mouse native FLL16M ownership on the report and PM threads."""

from types import SimpleNamespace

from superlamzu.builds.common import assemble
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms import native_clock as native
from superlamzu.platforms.thumb import call
from superlamzu.targets import pong_zero as T

READY = native.OFFSET + native.BYTES
QUIESCED, STATE_END, SESSION_SIZE = READY + 1, READY + 2, 64

_DRIVER = {
    T.MOUSE_FLL_DEVICE: bytes.fromhex("ec68080ec45f080e7857080e64730023bcae0023d56a070e"),
    T.MOUSE_FLL_TRANSITIONS: bytes.fromhex("8f17080e5317080e2f17080e"),
    0x0E085FC4: bytes.fromhex("0024f400bf19080ea919080e000000000048e8011e000000"),
    0x0E085794: bytes.fromhex("7719080e6119080e3919080e"),
    T.MOUSE_FLL_MANAGER: bytes.fromhex("10b5044611b900691c3010bd4068fff7d6ff031ea1bf2422"),
    T.MOUSE_FLL_REQUEST: bytes.fromhex("10b51446fff7c9ff20b12146bde81040fff71abf6ff0150010bd"),
    T.MOUSE_FLL_RELEASE: bytes.fromhex("08b5fff7d5ff18b1bde80840fcf72ebb6ff0150008bd"),
    T.MOUSE_FLL_CANCEL: bytes.fromhex("38b5a8b1a1b1eff31185602282f31288bff36f8f048bfff7cafe30b104f0070085f31188bff36f8f38bd"),
}
_OWNERS = {
    **T.MOUSE_CLOCK_SITES,
    T.MOUSE_TIMER_START: bytes.fromhex("10b54ff4d17007f0c1f904221c4b1d4cc3f8b421d4e8af2f62b9"),
    0x0E06C02E: bytes.fromhex("d86058601860054b187010bd"),
    T.MOUSE_TIMER_STOP: bytes.fromhex("10b50024104b4ff4d1701c7007f074f9042201204ff0ff310c4bc3f8b421"),
    T.MOUSE_HFXO_OFF: bytes.fromhex("00210122f8b5164b164dc3f840141a622b7843b9"),
    T.MOUSE_TRANSPORT_UNLOCK: bytes.fromhex("82f31188bff36f8f"),
    0x0E06E480: bytes.fromhex("00221a7003f06efbfff79eff"),
    0x0E06E4D6: bytes.fromhex("01221a7003f0e1f8"),
    0x0E06E4F8: bytes.fromhex("01221a7003f0d0f8"),
    0x0E06C824: bytes.fromhex("7cb7002300e001531051080e"),
    0x0E06C04C: bytes.fromhex("5fb70023"),
    0x0E06E528: bytes.fromhex("bcc90023"),
}


def _call(address):
    return call(address, target=T.MOUSE)


def _thread_only(label):
    return [
        ".hword 0xf3ef,0x8205", "cmp r2,#0", f"bne.w {label}",  # IPSR
        ".hword 0xf3ef,0x8210", "cmp r2,#0", f"bne.w {label}",  # PRIMASK
        ".hword 0xf3ef,0x8211", "cmp r2,#0", f"bne.w {label}",  # BASEPRI
    ]


def _qualified(label):
    return [line for address in (T.MOUSE_TIMER_READY, T.MOUSE_TRANSPORT, T.MOUSE_HFXO_HELD)
            for line in (f"ldr r2,={address:#x}", "ldrb r2,[r2]", "cmp r2,#1", f"bne.w {label}")]


def _driver_ready(label):
    return [f"ldr r2,={T.MOUSE_FLL_ACCURATE + 16:#x}", "ldr r2,[r2]",
            f"ldr r3,={T.MOUSE_FLL_TRANSITIONS:#x}", "cmp r2,r3", f"bne.w {label}"]


def install_core(builder, *, select=None):
    """Allocate clock code before the shared sensor receive hook."""
    if (builder.target.model, builder.target.role) != (T.MOUSE.model, T.MOUSE.role):
        raise ValueError("PONG sample clock requires the PONG Mouse APP")
    for address, preimage in (_DRIVER | _OWNERS).items():
        if any(builder.image.mem.get(address + i) != byte for i, byte in enumerate(preimage)):
            raise ValueError(f"PONG sample clock preimage changed at {address:#x}")
    if builder.extension_range is None:
        builder.prepare()
    target = SimpleNamespace(
        NATIVE_CLOCK_DEVICE=T.MOUSE_FLL_DEVICE, NATIVE_CLOCK_MANAGER=T.MOUSE_FLL_MANAGER,
        NATIVE_CLOCK_REQUEST=T.MOUSE_FLL_REQUEST, NATIVE_CLOCK_RELEASE=T.MOUSE_FLL_RELEASE,
        NATIVE_CLOCK_CANCEL=T.MOUSE_FLL_CANCEL, NATIVE_CLOCK_PREIMAGES=_DRIVER,
        flash_source=T.MOUSE.flash_source,
    )
    entries = native.install(builder, target=target, prefix="pong_fll", ready_offset=READY)
    flags = native.OFFSET + native.FLAGS
    # The STOP hook may run with BASEPRI raised. It only publishes OFF. The
    # original unmasked PM/transport boundary is responsible for driver calls.
    mark_off = builder.code("pong_fll_mark_off", [
        "cbz r0,done", "push {r4,r5,r6,lr}", "mov r4,r0",
        ".hword 0xf3ef,0x8510", "cpsid i", "movs r2,#0", f"strb r2,[r4,#{READY}]",
        "movs r2,#1", f"strb r2,[r4,#{QUIESCED}]", "movs r1,#0", *_call(entries["intent"]),
        ".hword 0xf385,0x8810", "pop {r4,r5,r6,pc}", "done:", "bx lr",
    ])
    retune = [] if select is None else ["movs r0,#1", *_call(select)]
    observe = builder.code("pong_fll_observe", [
        "cmp r0,#0", "beq.w absent", *_thread_only("absent"),
        "push {r4,r5,r6,r7,lr}", "sub sp,#4", "mov r4,r0",
        ".hword 0xf3ef,0x8710", "cpsid i",
        "movs r5,#0", "movs r6,#0",
        *_driver_ready("set_ready"), "movs r6,#1",
        f"ldrb r2,[r4,#{QUIESCED}]", "cmp r2,#0", "bne.w set_ready",
        *_qualified("set_ready"), "movs r5,#1",
        "set_ready:", f"strb r5,[r4,#{READY}]", f"ldrb r3,[r4,#{flags}]",
        f"tst r3,#{native.INITIALIZED}", "bne.w initialized",
        ".hword 0xf387,0x8810", "cmp r5,#0", "beq.w done",
        "mov r0,r4", *_call(entries["bootstrap"]), "b.w done",
        "initialized:", "cmp r5,#0", "bne.w on",
        f"tst r3,#{native.WANTED}", "beq.w unlock", "movs r2,#0", "b.w publish",
        "on:", "mov r0,r4", "movs r1,#2", *_call(entries["intent"]), "mov r2,r0",
        "publish:", "mov r0,r4", "mov r1,r5", *_call(entries["intent"]),
        "unlock:", ".hword 0xf387,0x8810", "cmp r6,#0", "beq.w done",
        "mov r0,r4", *_call(entries["reconcile"]),
        "done:", *retune, "add sp,#4", "pop {r4,r5,r6,r7,pc}", "absent:", "bx lr", ".ltorg",
    ])
    return dict(**entries, observe=observe, mark_off=mark_off, ready_offset=READY,
                quiesced_offset=QUIESCED)


def install_lifecycle(builder, entries, *, session, select=None):
    if session["bytes"] < SESSION_SIZE:
        raise ValueError("PONG sample clock requires its native heap region")
    refresh = builder.code("pong_fll_refresh_thread", [
        "push {r4,lr}", *lookup("r4"), "bne.w have",
        *_thread_only("done"), *_qualified("done"), *_driver_ready("done"),
        *_call(session["ensure"]), "mov r4,r0",
        "have:", "mov r0,r4", *_call(entries["observe"]),
        "done:", "pop {r4,pc}", ".ltorg",
    ])
    saved = "{r0-r3,r12,lr}"
    restore = ["msr apsr_nzcvq,r5", f"pop.w {saved}"]
    start = builder.code("pong_fll_timer_start", [
        "push {r4,r5,r6,lr}", f"push.w {saved}", "mrs r5,apsr", *lookup("r4"),
        "cbz r4,native_start", ".hword 0xf3ef,0x8610", "cpsid i",
        "movs r0,#0", f"strb r0,[r4,#{QUIESCED}]", ".hword 0xf386,0x8810",
        "native_start:", *restore, *_call(T.MOUSE_TIMER_START),
        f"push.w {saved}", "mrs r5,apsr", *_call(refresh),
        *restore, "pop {r4,r5,r6,pc}", ".ltorg",
    ])

    def choose(mode):
        # 0 restores the owned period; 1 checks the current gate; 2 forgets
        # ownership before the native STOP, without issuing another START.
        return [] if select is None else [f"movs r0,#{mode}", *_call(select)]

    def before(name, continuation, *, reconcile):
        cleanup = ["mov r0,r4", *_call(entries["observe"])] if reconcile else []
        return builder.code(name, [
            "push {r4,r5}", f"push.w {saved}", "mrs r5,apsr", *lookup("r4"),
            "mov r0,r4", *_call(entries["mark_off"]), *choose(0 if reconcile else 2), *cleanup,
            *restore, "pop {r4,r5}", f"b.w #{continuation:#x}", ".ltorg",
        ])

    stop = before("pong_fll_timer_stop", T.MOUSE_TIMER_STOP, reconcile=False)
    off = before("pong_fll_hfxo_off", T.MOUSE_HFXO_OFF, reconcile=True)
    # Native 04.11 restores BASEPRI before publishing transport state. Recheck
    # after the original post-store calls, with the original call result intact.
    transports = {
        target: builder.code(f"pong_fll_transport_{name}", [
            "push {r4,lr}", *_call(target), "push {r5,r6}", f"push.w {saved}", "mrs r5,apsr",
            *choose(1), *_call(refresh), *restore, "pop {r5,r6}", "pop {r4,pc}", ".ltorg",
        ])
        for name, target in zip(("wired", "radio"), dict.fromkeys(T.MOUSE_TRANSPORT_CALLS.values()))
    }
    hooks = {site: start for site in T.MOUSE_TIMER_START_CALLS}
    hooks.update({T.MOUSE_TIMER_STOP_CALL: stop, T.MOUSE_HFXO_OFF_CALL: off})
    hooks.update((site, transports[target]) for site, target in T.MOUSE_TRANSPORT_CALLS.items())
    for site, entry in hooks.items():
        builder.patch(site, T.MOUSE_CLOCK_SITES[site], assemble(f"bl #{entry:#x}", site),
                      "PONG Mouse native FLL report and PM lifecycle")
    entries.update(start=start, stop=stop, hfxo_off=off, transport=transports, hooks=hooks,
                   ensure=session["ensure"], session_bytes=session["bytes"], refresh=refresh)
    return entries
