"""Wire the PONG CPURAD and bind local and optional paired checks."""
from functools import partial

from superlamzu.platforms.performance import install_global_clock
from superlamzu.platforms.performance_checks import verify_clock_images
from superlamzu.targets.pong_zero import GLOBAL_CLOCK


def install(builder, stock_mouse, paired_mouse):
    from superlamzu.radio import pong_receiver_channels as channels
    from superlamzu.radio import pong_receiver_q5 as q5
    from superlamzu.radio import pong_receiver_q5_checks as q5_checks
    from superlamzu.radio import pong_receiver_relay as relay
    from superlamzu.radio import pong_receiver_version as version
    from superlamzu.updates import pong_ota_install_checks, pong_ota_receiver, pong_ota_receiver_checks
    from superlamzu.usb import pong_receiver_delivery_checks as delivery_checks
    from superlamzu.usb import pong_receiver_rate as usb_rate

    builder.prepare()
    relay_metadata = relay.install(builder)
    q5_radio = q5.install_radio(builder, ingest=relay_metadata["q5"]["ingest"])
    bulk_command = pong_ota_receiver.install(builder)
    channel_metadata = channels.install(builder, durable=True)
    version_metadata = version.install(builder, channel_handler=channel_metadata["command"],
                                       bulk_handler=bulk_command)
    rate_handoff = usb_rate.install(builder)
    clock = GLOBAL_CLOCK[builder.target.role]
    link = dict(install_global_clock(builder, clock, patch=builder.patch), coverage="partial",
                q5_radio=q5_radio, slice="global_hsfll_and_q5_ota_radio")
    features = {"link": {"R-OP23": version_metadata, "P-SLZ1": relay_metadata, "R-MATRIX-LINK": link},
                "channels": {"R-OP17": channel_metadata, "R-MATRIX-CHANNELS": channel_metadata},
                "usb": {"R-USB-RATE": rate_handoff},
                "updates": {"P-OTA": dict(builder.ota_bulk_receiver, coverage="partial",
                                          slice="numbered_receiver_transport" if paired_mouse is None
                                          else "numbered_transport_and_h20_install")}}
    mouse_image, mouse_settings = paired_mouse or (None, None)

    def verify_receiver_link(candidate, original):
        return dict(verify_clock_images(candidate, original, spec=clock),
                    q5_admission=q5_checks.verify_admission(candidate),
                    native_reports=delivery_checks.verify_factory_reports(candidate, original))

    def verify_usb_rate(candidate, original):
        from superlamzu.usb import pong_receiver_pacer_checks, pong_receiver_rate_checks

        checked = pong_receiver_rate_checks.verify(candidate, original)
        checked["pacer"] = pong_receiver_pacer_checks.verify(
            candidate, original, mouse_image or stock_mouse, stock_mouse)
        return checked

    def verify_receiver_ota(candidate, _original):
        transport = pong_ota_receiver_checks.verify_receiver(candidate, bulk_entry=bulk_command, original=_original)
        if paired_mouse is None:
            return transport
        paired = pong_ota_install_checks.verify_install(
            candidate, mouse_image, stock_mouse, mouse_settings["ota_query"],
            mouse_settings["ota_update"], mouse_image)
        return dict(result="PASS", transport=transport, paired_install=paired)

    checks = {("R-OP17", "R-MATRIX-CHANNELS"): partial(
                  channels.verify_durable, metadata=channel_metadata, mouse=mouse_image),
              "R-OP23": partial(version.verify, entry=builder.symbols["pong_receiver_product_version"],
                                retired_sync=True),
              "R-MATRIX-LINK": verify_receiver_link,
              "R-USB-RATE": verify_usb_rate,
              "P-OTA": verify_receiver_ota,
              "P-SLZ1": partial(relay.verify, entry=relay_metadata["entry"],
                                factory_mouse=stock_mouse, paired_mouse=paired_mouse)}
    return features, checks
