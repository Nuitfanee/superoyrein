"""PONG_ZERO .04.00 receiver CPURAD SUPER features."""

from functools import partial

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as p
from superlamzu.config.product_version import reply_lines, version_bytes
from superlamzu.platforms.performance import install_global_clock
from superlamzu.platforms.performance_checks import verify_clock_images
from superlamzu.targets.pong_zero_0400 import GLOBAL_CLOCK
from superlamzu.updates.ota_protocol import RX_COMMAND, RX_GROUP

from . import receiver_channels as channels, receiver_native as n, receiver_ota, receiver_q5


_LOCAL = bytes.fromhex("a12300e0a3232370")
PATCH_SITES = {
    n.LOCAL_HOOK: _LOCAL,
    **receiver_q5.PATCH_SITES,
    **receiver_ota.PATCH_SITES,
    **channels.PATCH_SITES,
}


def _branches(entry):
    return assemble([f"b.w #{entry:#x}", f"b.w #{entry + 4:#x}"], n.LOCAL_HOOK)


def _dispatch(builder, *, channels, bulk):
    n.guard(builder.image, {n.LOCAL_HOOK: _LOCAL}, "local dispatcher")
    # The first original route is group0 success; the second is native
    # unknown-group dispatch. The thread has already loaded r4 with its report.
    entry = builder.code("pong_receiver_product_version", [
        "ack:", "movs r3,#0xa1", "b.n release",
        f"cmp r3,#{RX_GROUP}", "bne slz1", "ldrb r3,[r4,#2]", "cbnz r3,unsupported",
        "ldrb r3,[r4,#5]", f"cmp r3,#{RX_COMMAND}", "bne unsupported", "mov r0,r4",
        f"bl #{bulk:#x}", "b.n ack",
        "slz1:", f"cmp r3,#{p.GROUP}", "bne unsupported", "ldrb r3,[r4,#2]", "cbnz r3,unsupported",
        "ldrh r3,[r4,#6]", f"cmp.w r3,#{p.CUSTOM5 << 8}", "beq channel",
        f"cmp.w r3,#{p.PRODUCT_VERSION << 8}", "bne unsupported",
        "ldrb r3,[r4,#5]", f"cmp r3,#{p.GET}", "bne invalid",
        "ldrb r3,[r4,#3]", "cmp r3,#2", "bne invalid",
        *reply_lines('PONG_ZERO'), "b.n ack",
        "channel:", "mov r0,r4", "ldrb r1,[r4,#3]", f"bl #{channels:#x}",
        "cbz r0,invalid", "strb r0,[r4,#3]", "b.n ack",
        "unsupported:", "movs r3,#0xa3", "b.n release",
        "invalid:", "movs r3,#0xa2",
        "release:", "strb r3,[r4]", f"b.w #{n.LOCAL_RELEASE:#x}", ".ltorg",
    ])
    builder.patch(n.LOCAL_HOOK, _LOCAL, _branches(entry), "PONG CPURAD local vendor Feature dispatch")
    return entry


def install(builder, stock_mouse, paired_mouse):
    from . import receiver_channel_checks, receiver_checks

    builder.prepare()
    # OTA guards include the stock local dispatch and both stock IRQ literals.
    bulk = receiver_ota.install(builder)
    relay, q5 = receiver_q5.install(builder)
    channel = channels.install(builder)
    local = _dispatch(builder, channels=channel["command"], bulk=bulk)
    clock = GLOBAL_CLOCK[builder.target.role]
    link = dict(install_global_clock(builder, clock, patch=builder.patch), coverage="partial",
                q5_radio=q5, slice="global_hsfll_and_q5_ota_radio")
    mouse = paired_mouse[0] if paired_mouse else stock_mouse
    features = {
        "link": {"R-OP23": dict(operation=p.PRODUCT_VERSION, version=list(version_bytes('PONG_ZERO')), entry=local),
                 "P-SLZ1": relay, "R-MATRIX-LINK": link},
        "channels": {"R-OP17": channel, "R-MATRIX-CHANNELS": channel},
        "updates": {"P-OTA": dict(builder.ota_bulk_receiver, coverage="partial",
                                  slice="numbered_receiver_transport",
                                  command=bulk)},
    }

    def verify_link(candidate, original):
        return dict(verify_clock_images(candidate, original, spec=clock),
                    q5_admission=receiver_checks.verify_q5(candidate, original, q5=q5))

    def verify_ota(candidate, _original):
        return receiver_checks.verify_receiver(candidate, bulk_entry=bulk)

    checks = {("R-OP17", "R-MATRIX-CHANNELS"): partial(
                  receiver_channel_checks.verify, metadata=channel, mouse=mouse),
              "R-OP23": partial(receiver_checks.verify_local, entry=local),
              "R-MATRIX-LINK": verify_link, "P-OTA": verify_ota,
              "P-SLZ1": partial(receiver_checks.verify_relay, metadata=relay,
                                stock_mouse=stock_mouse, paired_mouse=paired_mouse)}
    return features, checks
