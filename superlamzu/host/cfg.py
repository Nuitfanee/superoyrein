"""Configure the PONG ZERO SUPER mouse and its paired receiver."""
from __future__ import annotations

import argparse
import json
import math
import struct
import sys
import time

from superlamzu.config import pong_saved, protocol as abi
from superlamzu.config.product_version import version_bytes
from superlamzu.sensors import paw3950
from superlamzu.targets import pong_zero, target
from superlamzu.updates.ota_protocol import OP as OTA_OP


from . import pong_transport as native


hid = native
CfgError, CfgRejected = native.CfgError, native.CfgRejected


class Unsupported(CfgError):
    """A real unsupported reply, distinct from a failed communication."""


class ProtocolError(CfgError):
    """A successful transfer contained a malformed or incompatible reply."""


class ResponseTimeout(CfgError):
    """No terminal response arrived; the write may have reached the device."""


PONG_MODEL = "pong-zero"
PONG_HOP_FAMILIES = {bytes((0, 0, 4, 0)): "thorn", bytes((0, 0, 4, 11)): "lm20"}
PONG_CPI_STAGES = 6
PONG_LOD_CODES = {"0.7": 0x87, "1": 0x01, "2": 0x02}
PONG_EXTENSIONS = frozenset({abi.CAPS, abi.DEBOUNCE, abi.FPS, abi.FPS_CUSTOM, abi.SAVE_ADVANCED,
                             abi.PRODUCT_VERSION, OTA_OP, abi.SENSOR_RECIPE})
PONG_CAPS_MASK = abi.F_DB | abi.F_FPS | abi.F_FPS_CUSTOM | abi.F_ADV_SAVED
LOD_CODES = dict(abi.LOD_PRESETS)
LOD_LABELS = {code: label for label, code in LOD_CODES.items()}
PAW3950_LOD_CODES = dict(LOD_CODES)
FEATURES = {abi.DEBOUNCE: abi.F_DB, abi.FPS: abi.F_FPS,
            abi.LOCK: abi.F_LOCK, abi.STATS: abi.F_STATS, abi.FPS_CUSTOM: abi.F_FPS_CUSTOM,
            abi.SMOOTHING: abi.F_SMOOTHING,
            abi.SAVE_ADVANCED: abi.F_ADV_SAVED, abi.IDLE_TRACKING: abi.F_IDLE_TRACKING,
            abi.MOTION_PATH: abi.F_MOTION_PATH,
            abi.OPTICAL_CLICK: abi.F_OPTICAL_CLICK, abi.CHANNELS: abi.F_CHANNELS}
FEATURE_NAMES = {abi.F_DB: "db", abi.F_B: "downshift-b", abi.F_FPS: "fps",
                 abi.F_STATS: "stats", abi.F_LOCK: "lock",
                 abi.F_ADV_SAVED: "advanced-saved", abi.F_A: "downshift-a",
                 abi.F_FPS_CUSTOM: "custom-frame-timing",
                 abi.F_SMOOTHING: "down-smoothing", abi.F_IDLE_TRACKING: "idle-tracking",
                 abi.F_MOTION_PATH: "motion-path",
                 abi.F_OPTICAL_CLICK: "optical-click", abi.F_CHANNELS: "channels",
                 abi.F_RADIO_OUTCOMES: "receiver-window-outcomes"}

# docs/protocol.md: SLZ1 field map, layout version 1. Separate from the old Drako RAM layout.
STATS_COUNTERS = (
    "ticks", "not_ready", "health_skip", "health_trip", "last_bad_status",
    "reads_started", "read_start_fail", "spi_ok", "spi_bad", "reinit",
    "samples", "samples_motion", "tx_queued", "tx_full",
    "slot_ends", "acked", "no_ack", "hops", "link_lost", "link_up",
    "tx_attempts", "idle_slots", "miss_run", "max_miss_run",
    "lock_adjust", "lock_skip", "lock_rescue",
    "phase_count", "phase_sum_us", "phase_max_us", "period_us",
    "phase_bin0", "phase_bin1", "phase_bin2", "phase_bin3",
    "phase_bin4", "phase_bin5", "phase_bin6", "phase_bin7",
    "fps_apply", "fps_fail", "capture_fail", "reserved",
)


def decode_stats_record(record):
    """Decode exactly the documented 188-byte v1 record, without device access."""
    record = bytes(record)
    if len(record) != abi.STATS_BYTES:
        raise ProtocolError(f"STATS record must contain {abi.STATS_BYTES} bytes")
    if record[0] != 1:
        raise ProtocolError(f"unsupported STATS layout version {record[0]}; use stats --raw")
    for offset, label in ((1, "counting"), (2, "LOCK"), (9, "FPS pending"),
                          (10, "connected"), (12, "LOCK interval ownership")):
        if record[offset] not in (0, 1):
            raise ProtocolError(f"STATS {label} flag must be 0 or 1")
    lead, last_capture = struct.unpack_from("<HH", record, 4)
    if lead > 499:
        raise ProtocolError("STATS LOCK configured lead exceeds 499 us")
    return dict(layout_version=record[0], counting_enabled=bool(record[1]),
                lock_enabled=bool(record[2]), fps_requested=record[3], lead_us=lead,
                last_phase_capture_us=last_capture, fps_applied=record[8],
                fps_pending=bool(record[9]), last_connected=bool(record[10]),
                last_slot_state=record[11], lock_interval_owned=bool(record[12]),
                header_reserved_hex=record[13:16].hex(),
                counters=dict(zip(STATS_COUNTERS, struct.unpack_from("<43I", record, 16))),
                record_bytes=len(record), raw_hex=record.hex(), snapshot_atomic=False)


def integer(value, low, high, name):
    """Whole-number input only; 255 is 255 ms, never a special override code."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise CfgError(f"{name} must be an integer in {low}..{high}")
    try:
        result = int(value, 10) if isinstance(value, str) else value
    except ValueError:
        raise CfgError(f"{name} must be an integer in {low}..{high}") from None
    if not low <= result <= high:
        raise CfgError(f"{name} must be in {low}..{high}")
    return result


def profile_number(value):
    return integer(value, 1, abi.PROFILE_COUNT, "profile")


def _pong_lod_code(value, *, estimate=False):
    try:
        mm = float(str(value).strip().lower().removesuffix("mm"))
    except ValueError:
        mm = math.nan
    for label, code in PONG_LOD_CODES.items():
        if mm == float(label):
            return code
    if not estimate:
        raise CfgError("PONG LOD presets are 0.7, 1 and 2 mm; use lod-mm for estimated heights")
    if not 0.5 <= mm <= 13.2:
        raise CfgError("PONG lod-mm must be a height in 0.5..13.2 mm (estimate range)")
    # Estimate from the native 1 mm (0x85) and 2 mm (0x8F) sensor thresholds.
    code = 0x80 | round((mm - 0.5) * 10)
    if code == PONG_LOD_CODES["0.7"]:
        raise CfgError("1.2 mm maps to 0x87, which selects the 0.7 mm preset; use 1.1 or 1.3 mm")
    return code


def _pong_lod_text(code):
    for label, preset in PONG_LOD_CODES.items():
        if code == preset:
            return f"{label} mm preset (raw 0x{code:02X})"
    if code & 0x80:
        return f"~{(5 + (code & 0x7F)) / 10:.1f} mm (estimated; raw 0x{code:02X})"
    return f"raw 0x{code:02X} (no height estimate)"


def _pong_lod_reply_matches(reply, request):
    return (len(reply) >= 8 and reply[2:7] == request[2:7]
            and (request[5] == 0x88 or reply[7] == request[7]))


class Link(native.Link):
    """Correlate replies and submit each SET only once."""

    def xfer(self, req, strict=True, rounds=5, poll=30):
        return self._exchange(req)

    def _read_reply(self):
        try:
            reply = super()._get()
        except IndexError:
            raise ProtocolError("truncated HID reply") from None
        if len(reply) < 6:
            raise ProtocolError("truncated HID reply")
        return reply

    @staticmethod
    def _is_slz1(req):
        return req[4] == abi.GROUP and req[5] in (abi.GET, abi.SET)

    @staticmethod
    def _reject(reply, req):
        if reply[0] == 0xA3:
            message = f"command unsupported (reply 0xA3, group {req[4]} cmd 0x{req[5]:02X})"
            if req[3:8] == bytes((2, abi.GROUP, abi.GET, 0, abi.CAPS)):
                message += "; factory PONG ZERO firmware does not provide SLZ1 extensions"
            raise Unsupported(message)
        if reply[0] == 0xA2:
            raise CfgRejected(f"mouse rejected this value (reply 0xA2, group {req[4]} cmd 0x{req[5]:02X})")

    @staticmethod
    def _matches(reply, req):
        if reply[2] != req[2] or reply[4:6] != req[4:6]:
            return False
        if not Link._is_slz1(req):
            return True
        if reply[3] > len(reply) - 6:
            raise ProtocolError("truncated SLZ1 reply")
        data, op, write = reply[6:6+reply[3]], req[7], req[5] == abi.SET
        if reply[0] in (0xA2, 0xA3):
            # Legacy firmware may return only a status. An echoed request must match.
            return (len(data) < 2 or data[:2] == req[6:8]
                    or (op == abi.CAPS and data[:4] == abi.MAGIC))
        if op == abi.CAPS:
            return len(data) == 12 and data[:4] == abi.MAGIC
        if op == abi.DEBOUNCE:
            return len(data) == 5 and data[0] == req[6] and (not write or data[1:] == req[8:12])
        if data[:2] != req[6:8]:
            return False
        if op == abi.LINK_POLICY:
            return len(data) == 16 and data[2:4] == req[8:10]
        if op == abi.SYNC:
            return len(data) == 8 and data[2] == req[8] and (not write or data[3] == req[9])
        if write:
            if op == abi.FPS:
                return data[2:3] == req[8:9]
            if op == abi.FPS_CUSTOM:
                return data[2:3] == bytes((abi.CUSTOM_FPS_ID,)) and data[5:8] == req[8:11]
            if op == abi.LOCK:
                return data[2:5] == req[8:11]
        if op == abi.STATS and (not write or req[8] < 2):
            return data[2:3] == req[8:9]
        return True

    def _exchange(self, req):
        read = bool(req[5] & 0x80)
        unmatched = False
        # Consume late/pending frames without replaying a write or changing target.
        for attempt in range(30):
            if attempt == 0 or (read and attempt in (9, 18)):
                if self.verbose:
                    print("    ->", req[:16].hex(" "))
                self.dev.set_report(req)
            time.sleep(self.delay)
            reply = self._read_reply()
            if (reply[0] == 0xA4 and req[2] == 2 and self._is_slz1(req)
                    and reply[1:len(req)] == req[1:]):
                raise CfgError("receiver has no active mouse link; wake the mouse and read its state before retrying")
            if reply[0] not in (0xA1, 0x02, 0xA2, 0xA3):
                continue
            if self._matches(reply, req):
                self._reject(reply, req)
                return reply
            unmatched = unmatched or reply[4:6] == req[4:6]
        if unmatched:
            raise ProtocolError("device did not confirm this request; replies did not match")
        if req[2] in (1, 2):
            raise ResponseTimeout("receiver did not confirm this request; wake the mouse and read its state before retrying")
        raise ResponseTimeout("mouse did not confirm this request; read its state before retrying")

    def require_pong_version(self, endpoint):
        request = native.pkt(endpoint, 2, abi.GROUP, abi.GET, 0, abi.PRODUCT_VERSION)
        reply = self._exchange(request)
        version = version_bytes('PONG_ZERO')
        if (reply[0] != 0xA1 or reply[2:6] != bytes((endpoint, 5, abi.GROUP, abi.GET))
                or reply[6:11] != bytes((0, abi.PRODUCT_VERSION)) + version):
            current = '.'.join(map(str, version))
            raise ProtocolError(f"PONG target{endpoint} must confirm SUPER v{current} (op23)")

    def pong_receiver_factory_version(self):
        reply = self._exchange(native.pkt(0, 16, 0, 0x81))
        # The seventh CPURAD payload byte is runtime status, not part of the identity.
        if (len(reply) < 13 or reply[:6] != b"\xa1\0\0\x07\0\x81"
                or int.from_bytes(reply[10:12], 'big') != pong_zero.RECEIVER_APP_PID):
            raise ProtocolError("invalid PONG receiver GetFW reply")
        return reply[6:10]


class MouseRelayLink(Link):
    """One receiver, one association; only GET may be resent on wireless loss."""
    def __init__(self, dev, delay, verbose, family, mouse=None):
        if family == PONG_MODEL:
            if mouse != PONG_MODEL:
                raise CfgError("PONG relay requires an explicit --mouse pong-zero")
        super().__init__(dev, delay, verbose)
        self.family, self.mouse = family, mouse
        self.peer_pid = None
        self.verify_write = False

    def check_binding(self):
        # Receiver native linked identity, also used by the vendor driver.
        raw = self._exchange(native.pkt(1, 6, 0, 0x8B, 2))
        pong = self.family == PONG_MODEL
        if (len(raw) < 12 or raw[3] not in (2, 6)
                or pong and (raw[0] != 0xA1 or raw[3] != 6 or raw[6:8] != b'\x02\x01')):
            raise ProtocolError('incomplete linked mouse identity')
        vid, pid = struct.unpack_from('>HH', raw, 8)
        wanted_vid = pong_zero.USB_VID if pong else target.VID
        allowed = ({pong_zero.MOUSE_APP_PID} if pong else
                   {model_pid for name, model_pid in target.SENSOR_TUNE_PIDS.items()
                    if RECEIVER_MOUSE_FAMILIES[name] == self.family and self.mouse in (None, name)})
        if vid != wanted_vid or pid not in allowed or (self.peer_pid is not None and self.peer_pid != pid):
            raise CfgError(f'linked mouse {vid:04X}:{pid:04X} does not match this receiver session')
        return pid

    def check_peer(self):
        pid = self.check_binding()
        if self.family == PONG_MODEL:
            # A saved binding can survive disconnection or a firmware change.
            self.require_pong_version(2)
        self.peer_pid = pid

    @staticmethod
    def _native_lod(req):
        return (len(req) == 64 and req[:5] == b"\x00\x00\x02\x02\x01"
                and 1 <= req[6] <= abi.PROFILE_COUNT
                and (req[5] == 0x08 or req[5] == 0x88 and req[7] == 0) and not any(req[8:]))

    def _matches(self, reply, req):
        if self.family == PONG_MODEL and self._native_lod(req):
            return _pong_lod_reply_matches(reply, req)
        return super()._matches(reply, req)

    def xfer(self, req, strict=True, rounds=3, poll=8):
        if req[2] != 2:
            raise ProtocolError('mouse relay accepts only linked-mouse requests')
        if self.family == PONG_MODEL and not (self._is_slz1(req) or self._native_lod(req)):
            raise ProtocolError('PONG mouse relay accepts only SLZ1 and native LOD operations')
        write = not (req[5] & 0x80)
        if self.peer_pid is None or write or self.verify_write:
            self.check_peer()
        self.verify_write = write
        return self._exchange(req)


class Mouse(native.Mouse):
    """Native profile settings and versioned SLZ1 DB/global runtime operations."""

    def __init__(self, link, target_byte=0, profile=None, *, model=None):
        super().__init__(link, target_byte, None if profile is None else profile_number(profile))
        self._model = model
        self._caps = None
        self._sensor_geometry = None

    @property
    def profile(self):
        if self._model == PONG_MODEL and self._profile is None:
            raise CfgError("PONG debounce requires an explicit --profile 1..3")
        return profile_number(super().profile)

    def dpi_max(self):
        return self.sensor_geometry()["cpi_max"]

    def dpi_step(self):
        return self.sensor_geometry()["cpi_step"]

    def sensor_geometry(self):
        if self._sensor_geometry is None:
            if self._model == PONG_MODEL:
                caps = self.capabilities()
                return dict(sensor_model=2, sensor="PAW3950", cpi_min=caps["cpi_min"],
                            cpi_max=caps["cpi_max"], cpi_step=caps["cpi_step"])
            model = self.sensor_model()
            self._sensor_geometry = (
                dict(sensor_model=model, sensor="PAW3950", cpi_min=50,
                     cpi_max=30000, cpi_step=50)
                if model == 2 else
                dict(sensor_model=model, sensor="PAW3955" if model == 4 else f"model {model}", cpi_min=1,
                     cpi_max=abi.NATIVE_CPI_MAX, cpi_step=1))
        return dict(self._sensor_geometry)

    def set_profile(self, idx):
        return super().set_profile(profile_number(idx))

    def reset_profile(self, idx):
        return super().reset_profile(profile_number(idx))

    def lod_codes(self):
        if self._model == PONG_MODEL:
            return dict(PONG_LOD_CODES)
        return dict(PAW3950_LOD_CODES if self.sensor_geometry()["sensor_model"] == 2
                    else LOD_CODES)

    def lod_raw(self):
        if self._model == PONG_MODEL:
            return self._pong_lod_request(0x88)
        return super().lod_raw()

    def lod(self):
        code = self.lod_raw()
        labels = {value: label for label, value in self.lod_codes().items()}
        if code not in labels:
            raise ProtocolError(f"unsupported sensor LOD code 0x{code:02X}; no height is inferred")
        return float(labels[code])

    def set_lod(self, mm):
        if self._model == PONG_MODEL:
            return self.set_lod_raw(_pong_lod_code(mm))
        try:
            value = float(str(mm).lower().removesuffix("mm"))
        except (TypeError, ValueError):
            value = None
        available = LOD_CODES | PAW3950_LOD_CODES
        if value not in {float(label) for label in available}:
            raise CfgError("LOD must be a supported sensor preset")
        choices = self.lod_codes()
        code = {float(label): code for label, code in choices.items()}.get(value)
        if code is None:
            raise CfgError(f"LOD must be one of {', '.join(choices)} mm for this sensor")
        return self.set_lod_raw(code)

    def set_lod_raw(self, code):
        code = integer(code, 0, 255, "LOD code")
        if self._model == PONG_MODEL:
            self._pong_lod_request(0x08, code)
            return
        if code not in {*LOD_LABELS, *PAW3950_LOD_CODES.values()}:
            raise CfgError("unsupported sensor LOD code")
        if code not in self.lod_codes().values():
            raise CfgError("LOD code is not supported by this sensor")
        # Bypass the reference's Drako-specific rejection/reflash advice.
        self._set(2, 1, 8, code)

    def _pong_lod_request(self, command, code=0):
        if self.t == 2 and self._profile is None:
            raise CfgError("PONG LOD through a receiver requires --profile 1..3")
        self.capabilities()
        profile = self.active_profile() if self._profile is None else self.profile
        request = native.pkt(self.t, 2, 1, command, profile, code)
        write = command == 0x08
        reply = self.l.xfer(request, strict=True, rounds=1) if write else self.l.xfer(request)
        if not _pong_lod_reply_matches(reply, request) or reply[0] != 0xA1:
            what = "write acknowledgement" if write else "readback"
            raise ProtocolError(f"PONG LOD {what} does not match the request")
        return reply[7]

    def set_panel_debounce(self, ms):
        self._set(2, 0, 0x08, integer(ms, 0, 255, "panel pre ms"))

    def validate_stages(self, stages):
        stages = list(stages)
        maximum = PONG_CPI_STAGES if self._model == PONG_MODEL else native.MAX_STAGES
        if not 1 <= len(stages) <= maximum:
            raise CfgError(f"give 1..{maximum} CPI stages")
        for stage in stages:
            if len(stage) != 2:
                raise CfgError("each CPI stage needs X and Y")
            for v in stage:
                integer(v, 1, abi.EQUIVALENT_CPI_MAX, "CPI")
        geometry = self.sensor_geometry()
        if geometry["sensor_model"] == 4 and any(max(pair) > abi.NATIVE_CPI_MAX for pair in stages):
            if self.sensor_recipe()['capabilities'] & 32:
                geometry['cpi_max'] = abi.EQUIVALENT_CPI_MAX
        for stage in stages:
            for value in stage:
                integer(value, geometry["cpi_min"], geometry["cpi_max"], "CPI")
                if value % geometry["cpi_step"]:
                    raise CfgError(f'{geometry["sensor"]} CPI must be a multiple of '
                                   f'{geometry["cpi_step"]}')
        return stages

    def set_stages(self, stages):
        stages = self.validate_stages(stages)
        if self._model == PONG_MODEL:
            axes = b"".join(struct.pack(">HH", x, y) for x, y in stages)
            return self._pong_cpi_write(1, bytes((len(stages),)) + axes, 2 + len(axes))
        return super().set_stages(stages)

    def stages(self):
        if self._model != PONG_MODEL:
            return super().stages()
        data = self._pong_cpi_read(0x81, 10, PONG_CPI_STAGES)
        count = data[1]
        if not 1 <= count <= PONG_CPI_STAGES or len(data) not in (2 + 4 * count, 26):
            raise ProtocolError("PONG CPI stage list has an invalid count or length")
        return list(struct.iter_unpack(">HH", data[2:2 + 4 * count]))

    def active_stage(self):
        if self._model != PONG_MODEL:
            return super().active_stage()
        data = self._pong_cpi_read(0x82, 2)
        if len(data) != 2 or not 1 <= data[1] <= PONG_CPI_STAGES:
            raise ProtocolError("PONG active CPI stage has an invalid index or length")
        return data[1]

    def active_profile(self):
        if self._model != PONG_MODEL:
            return super().active_profile()
        reply = self.l.xfer(native.pkt(0, 1, 0, 0x85))
        if len(reply) < 7 or reply[0] != 0xA1 or reply[2:6] != b"\0\1\0\x85":
            raise ProtocolError("PONG active profile has an invalid reply")
        return profile_number(reply[6])

    def _pong_cpi_read(self, command, size, *args):
        profile = self.profile
        try:
            reply = self.l.xfer(native.pkt(0, size, 1, command, profile, *args))
        except (ProtocolError, ResponseTimeout) as exc:
            raise ProtocolError(f'PONG CPI readback could not be confirmed: {exc}') from exc
        if (len(reply) < 8 or reply[0] != 0xA1 or reply[2] != 0 or reply[4:7] != bytes((1, command, profile))
                or not 2 <= reply[3] <= len(reply) - 6):
            raise ProtocolError("PONG CPI readback does not match the profile or request")
        return bytes(reply[6:6 + reply[3]])

    def set_active_stage(self, idx):
        if self._model == PONG_MODEL:
            idx = integer(idx, 1, PONG_CPI_STAGES, "stage")
            return self._pong_cpi_write(2, bytes((idx,)), 2)
        return super().set_active_stage(idx)

    def _pong_cpi_write(self, command, body, size):
        if self.t != 0:
            raise Unsupported("PONG CPI writes require a direct USB connection")
        self.capabilities()
        request = native.pkt(0, size, 1, command, self.profile, *body)
        reply = self.l.xfer(request, strict=True, rounds=1)
        if (len(reply) < 6 + size or reply[0] != 0xA1
                or reply[2:6 + size] != request[2:6 + size]):
            raise ProtocolError("PONG CPI write acknowledgement mismatch")

    def _check_pong_extension(self, op):
        if self._model == PONG_MODEL and op not in PONG_EXTENSIONS:
            raise Unsupported(f'SLZ1 operation {op} is not a PONG SUPER operation')

    def _extension(self, profile, op, args=(), *, write=False, reply_length):
        """SLZ1 envelope only; advanced operation payloads belong to their ABI owner."""
        self._check_pong_extension(op)
        data = (profile, op, *args)
        if len(data) > 58 or any(type(v) is not int or not 0 <= v <= 255 for v in data):
            raise CfgError("invalid SLZ1 payload")
        cmd = abi.SET if write else abi.GET
        reply = self.l.xfer(native.pkt(self.t, len(data), abi.GROUP, cmd, *data))
        if self._model == PONG_MODEL and reply[0] != 0xA1:
            raise ProtocolError("invalid PONG SLZ1 success status")
        lengths = (reply_length,) if isinstance(reply_length, int) else tuple(reply_length)
        if reply[3] not in lengths or len(reply) < 6 + reply[3]:
            raise ProtocolError(f"SLZ1 reply length {reply[3]}, expected {reply_length}")
        return bytes(reply[6:6 + reply[3]])

    def capabilities(self, refresh=False):
        if self._caps is None or refresh:
            payload = self._extension(0, abi.CAPS, reply_length=12)
            try:
                caps = abi.decode_capabilities(payload)
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc
            if caps["profiles"] != abi.PROFILE_COUNT:
                raise ProtocolError("SLZ1 target geometry does not match the PONG ZERO adapter")
            if self._model == PONG_MODEL:
                if caps["cpi_max"] != paw3950.CPI_MAX or caps["stats_bytes"] or caps["flags"] & ~PONG_CAPS_MASK:
                    raise ProtocolError("SLZ1 capabilities do not match PONG PAW3950")
                caps.update(cpi_min=paw3950.CPI_MIN, cpi_step=paw3950.CPI_STEP)
            elif caps["cpi_max"] == paw3950.CPI_MAX:
                geometry = self.sensor_geometry()
                if geometry["sensor_model"] != 2:
                    raise ProtocolError("SLZ1 30000-CPI capability requires the PAW3950 sensor identity")
                caps.update(cpi_min=geometry["cpi_min"], cpi_step=geometry["cpi_step"])
            elif caps["cpi_max"] != abi.NATIVE_CPI_MAX:
                raise ProtocolError("SLZ1 target geometry does not match the PONG ZERO adapter")
            self._caps = caps
        return dict(self._caps)

    def require(self, op):
        self._check_pong_extension(op)
        if op not in FEATURES:
            raise CfgError(f"no host contract for operation {op}")
        caps = self.capabilities()
        if not caps["flags"] & FEATURES[op]:
            raise Unsupported(f"SLZ1 operation {op} is not enabled in this firmware build")
        return caps

    def debounce_values(self):
        self.require(abi.DEBOUNCE)
        profile = self.profile
        data = self._extension(profile, abi.DEBOUNCE, reply_length=5)
        if data[0] != profile:
            raise ProtocolError(f"SLZ1 DB reply profile {data[0]}, expected {profile}")
        return tuple(data[1:])

    def set_debounce(self, values):
        values = tuple(values)
        if len(values) != 4:
            raise CfgError("debounce requires PRE POST PLOCK RELOCK integer ms")
        values = tuple(integer(v, 0, 255, name + " ms") for name, v in zip(abi.DB_NAMES, values))
        self.require(abi.DEBOUNCE)
        profile = self.profile
        reply = self._extension(profile, abi.DEBOUNCE, values, write=True, reply_length=5)
        if reply != bytes((profile, *values)):
            raise ProtocolError("SLZ1 DB SET reply does not match the requested profile/values")
        verify(self.debounce_values, values, "debounce readback")
        return values

    def click_debounce(self, tries=1):
        return dict(zip(abi.DB_NAMES, self.debounce_values()))

    def debounce_set(self, name, value, fine=None):
        if fine is not None:
            raise CfgError("LAMZU uses native integer ms; no fine/override encoding")
        if name not in abi.DB_NAMES:
            raise CfgError("unknown debounce field")
        ms = integer(value, 0, 255, name + " ms")
        values = list(self.debounce_values())
        values[abi.DB_NAMES.index(name)] = ms
        return self.set_debounce(values)

    def advanced_persistence(self):
        if self.capabilities()["flags"] & abi.F_ADV_SAVED:
            return "F_ADV_SAVED: explicit device save available; changes remain in the current power session until save-advanced"
        if self._model == PONG_MODEL:
            return "current power session only"
        return "current power session only; reboot restores FPS stock / LOCK off"

    def _global_extension(self, op, args=(), *, write=False, reply_length):
        self.require(op)
        data = self._extension(0, op, args, write=write, reply_length=reply_length)
        if data[:2] != bytes((0, op)):
            raise ProtocolError(f"SLZ1 operation {op} reply has an incorrect global profile/operation")
        return data

    def _decode_fps(self, data):
        requested, applied, pending, count = data[2:]
        if pending not in (0, 1):
            raise ProtocolError("SLZ1 FPS pending must be 0 or 1")
        if count != self.capabilities()["preset_count"]:
            raise ProtocolError("SLZ1 FPS preset count disagrees with capabilities")
        custom = bool(self.capabilities()["flags"] & abi.F_FPS_CUSTOM)
        if count == 0 or any(i >= count and not (custom and i == abi.CUSTOM_FPS_ID)
                             for i in (requested, applied)):
            raise ProtocolError("SLZ1 FPS requested/applied id is outside the advertised preset count")
        return dict(requested=requested, applied=applied, pending=bool(pending), preset_count=count)

    def fps_status(self):
        return self._decode_fps(self._global_extension(abi.FPS, reply_length=6))

    def smoothing_status(self):
        raw = self._global_extension(abi.SMOOTHING, reply_length=3)[2]
        index = (raw >> 3) & 7
        values = (None, 2, 0x10, 0x13, 0x27, 0x90)
        if raw & 0x80 or index >= len(values) or (raw & 4 and (raw & 66 or not index)):
            raise ProtocolError('invalid smoothing state')
        return dict(requested='reduced' if raw & 1 else 'stock', pending=bool(raw & 2),
                    verified=bool(raw & 4), failed=bool(raw & 64),
                    register_value=values[index] if raw & 4 else None)

    def sync(self, enabled=None):
        """Discover v1 on this mouse; never infer it from the product version."""
        self._check_pong_extension(abi.SYNC)
        self.capabilities()

        def exchange(value=None):
            args = (abi.SYNC_VERSION,) if value is None else (abi.SYNC_VERSION, int(value))
            raw = self._extension(0, abi.SYNC, args, write=value is not None, reply_length=8)
            try:
                return abi.decode_sync(raw)
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc

        try:
            status = exchange()
        except CfgRejected as exc:
            raise Unsupported('this mouse does not provide sync v1') from exc
        if enabled is None:
            return status
        want = _switch(enabled)
        try:
            ack = exchange(want)
        except (ResponseTimeout, OSError, hid.HidIOError):
            # A lost acknowledgment is ambiguous. Only read the original operation.
            ack = None
        status = exchange()
        if status['enabled'] != want or ack is not None and ack['enabled'] != want:
            raise ProtocolError('sync ACK/readback mismatch')
        return status

    def probe_sync(self):
        try:
            return self.sync()
        except Unsupported:
            return None

    def wired_phase(self, enabled=None):
        def exchange(*values, write=False):
            try:
                raw = self._extension(0, abi.WIRED_PHASE, values, write=write, reply_length=6)
            except CfgRejected as exc:
                raise Unsupported('this mouse does not provide wired-phase v1') from exc
            try:
                return abi.decode_wired_phase(raw)
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc
        status = exchange()
        if enabled is None:
            return status
        want = _switch(enabled)
        ack = exchange(int(want),write=True)
        status = exchange()
        if any(row['requested'] != want for row in (ack,status)):
            raise ProtocolError('wired phase ACK/readback mismatch')
        return status

    def sensor_recipe(self, **choices):
        def exchange(args=()):
            try:
                result = abi.decode_recipe(self._extension(0, abi.SENSOR_RECIPE, args,
                                                           write=bool(args), reply_length=13))
                if self._model == PONG_MODEL:
                    if result.pop('ce_lite') or result['capabilities'] & ~pong_saved.RECIPE_MASK:
                        raise ProtocolError('invalid PONG sensor recipe capabilities or status')
                return result
            except CfgRejected as exc:
                if args:
                    raise CfgError('sensor recipe rejected') from exc
                raise Unsupported('sensor recipe unavailable') from exc
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc

        status = exchange()
        wanted = status['requested'].copy()
        for name, value in choices.items():
            if name not in wanted:
                raise CfgError(f'unknown recipe field {name}')
            if value is None:
                continue
            if not status['capabilities'] & (1 << list(wanted).index(name)):
                raise Unsupported(f'unsupported recipe field {name}')
            wanted[name] = value
        if wanted == status['requested']:
            return status
        try:
            args = abi.encode_recipe(wanted)
        except ValueError as exc:
            raise CfgError('invalid recipe selection') from exc
        ack = exchange(args)
        status = exchange()
        if (any(r['requested'] != wanted for r in (ack, status))
                or status['generation'] != ack['generation']):
            raise ProtocolError('sensor recipe ACK/readback mismatch')
        return status

    def sensor_policy(self, *, fix_ab=None, ce_lite=None):
        """Read or apply revised per-recipe policy without changing persistent preferences."""
        options = {'fix_ab': (abi.TUNE_FIX_AB, fix_ab), 'ce_lite': (abi.TUNE_CE_LITE, ce_lite)}
        mask = sum(bit for bit, choice in options.values() if choice is not None)
        value = sum(bit for bit, choice in options.values() if choice is not None and _switch(choice))

        def exchange(*args, write=False):
            raw = self._extension(0, abi.SENSOR_POLICY, args, write=write, reply_length=8)
            try:
                return abi.decode_sensor_policy(raw)
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc

        try:
            result = exchange()
        except CfgRejected as exc:
            raise Unsupported('this mouse does not provide sensor policy (op22)') from exc
        if mask & ~result['supported']:
            raise Unsupported('this mouse does not support all requested sensor options')
        if mask and (result['requested'] & mask != value or result['state'] == 'failed'):
            for response in (lambda: exchange(mask, value, write=True), exchange):
                result = response()
                if mask & ~result['supported'] or result['requested'] & mask != value or result['state'] == 'failed':
                    raise ProtocolError('sensor policy ACK/readback mismatch')
        result['options'] = {name: dict(supported=bool(result['supported'] & bit),
                                        requested=bool(result['requested'] & bit),
                                        active=bool(result['active'] & bit))
                             for name, (bit, _) in options.items()}
        return dict(result, operation=abi.SENSOR_POLICY, persistence=dict.fromkeys(options, 'advanced-save'))

    def tracking_status(self):
        value = self._global_extension(abi.IDLE_TRACKING, reply_length=3)[2]
        if value not in (0, 1):
            raise ProtocolError('invalid idle tracking state')
        return dict(enabled=bool(value))

    def tracking_set(self, enabled):
        value = int(_switch(enabled))
        reply = self._global_extension(abi.IDLE_TRACKING, (value,), write=True, reply_length=3)
        result = self.tracking_status()
        if reply[2] != value or result['enabled'] != bool(value):
            raise ProtocolError('idle tracking ACK/readback mismatch')
        return result

    def motion_path(self, path=None):
        """Read delivery mode; select thread/direct when the device supports it."""
        self._check_pong_extension(abi.MOTION_PATH)
        if path is None and not self.capabilities()['flags'] & abi.F_MOTION_PATH:
            # Fixed-direct MAYA has a read-only compatibility operation, not a selector.
            if self._extension(0, abi.MOTION_PATH, reply_length=3) == bytes((0,abi.MOTION_PATH,1)):
                return 'direct'
            raise Unsupported('firmware has no confirmed native direct path or path selector')
        if path is not None:
            if path not in ('thread', 'direct'):
                raise CfgError('path must be thread or direct')
            value = int(path == 'direct')
            reply = self._global_extension(abi.MOTION_PATH, (value,), write=True, reply_length=3)
            if reply[2] != value:
                raise ProtocolError('motion path ACK mismatch')
        value = self._global_extension(abi.MOTION_PATH, reply_length=3)[2]
        if value not in (0, 1):
            raise ProtocolError('invalid motion path')
        result = 'direct' if value else 'thread'
        if path is not None and result != path:
            raise ProtocolError('motion path readback mismatch')
        return result

    def _decode_advanced(self, raw):
        from superlamzu.config.settings import decode_record
        if raw[2] not in (0, 1):
            raise ProtocolError('invalid saved settings validity')
        if self._model == PONG_MODEL:
            decode_record = pong_saved.decode_record
        try:
            record = decode_record(raw[3:]) if raw[2] else None
        except ValueError as exc:
            raise ProtocolError(str(exc)) from exc
        return dict(valid=bool(raw[2]), settings=record)

    def saved_advanced(self):
        return self._decode_advanced(self._global_extension(abi.SAVE_ADVANCED, reply_length=19))

    def live_delta(self, enabled=None):
        value = None if enabled is None else int(_switch(enabled))

        def exchange(args=(), write=False):
            raw = self._extension(0, abi.LIVE_DELTA, args, write=write, reply_length=5)
            try:
                return abi.decode_live_delta(raw)
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc

        try:
            result = exchange()
        except CfgRejected as exc:
            raise Unsupported('this mouse does not provide live-delta') from exc
        if value is not None:
            for action in (lambda: exchange((value,), True), exchange):
                result = action()
                if result['enabled'] != bool(value):
                    raise ProtocolError('live-delta ACK/readback mismatch')
        return result

    def channels(self, action=None):
        """Per-channel diagnostics; capability identifies corrected outcomes."""
        if action is not None:
            if action not in ('off','on','reset'):
                raise CfgError('channels action must be off, on or reset')
            ack=self._global_extension(abi.CHANNELS,(('off','on','reset').index(action),),
                                       write=True,reply_length=(28,36))
            try:
                abi.decode_channels(ack)
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc
            if action!='reset' and ack[2]!=int(action=='on'):
                raise ProtocolError('channels enable ACK mismatch')
        raw=self._global_extension(abi.CHANNELS,reply_length=(28,36))
        try:
            result=abi.decode_channels(raw)
        except ValueError as exc:
            raise ProtocolError(str(exc)) from exc
        if action in ('on','off') and raw[2]!=int(action=='on'):
            raise ProtocolError('channels enable readback mismatch')
        result['outcome_semantics'] = (abi.RADIO_OUTCOME_SEMANTICS
            if self.capabilities()['flags'] & abi.F_RADIO_OUTCOMES else 'legacy-unverified')
        return result

    def optical_click(self, mode=None):
        """Deprecated compatibility API for old F_OPTICAL_CLICK firmware only.

        Current firmware uses native debounce and does not advertise this bit.
        """
        modes=('stock','optical-direct')
        if mode is not None:
            if mode not in modes:raise CfgError('click mode must be stock or optical-direct')
            ack=self._global_extension(abi.OPTICAL_CLICK,(modes.index(mode),),write=True,reply_length=12)
            if ack[2]!=modes.index(mode):raise ProtocolError('click request ACK mismatch')
        raw=self._global_extension(abi.OPTICAL_CLICK,reply_length=12)
        if (any(v not in (0,1) for v in raw[2:6]) or raw[10] not in (0,1)
                or raw[11]>31 or raw[4] != (raw[2]^raw[3])):
            raise ProtocolError('invalid optical click status')
        if mode is not None and raw[2]!=modes.index(mode):raise ProtocolError('click request readback mismatch')
        return dict(requested=modes[raw[2]],effective=modes[raw[3]],pending=bool(raw[4]),
                    ready=bool(raw[5]),overflow=int.from_bytes(raw[6:10],'little'),
                    edge_loss=bool(raw[10]),queued=raw[11])

    def save_advanced(self):
        reply = self._global_extension(abi.SAVE_ADVANCED, (1,), write=True, reply_length=19)
        readback = self._global_extension(abi.SAVE_ADVANCED, reply_length=19)
        result = self._decode_advanced(readback)
        if reply[2] != 1 or not result['valid']:
            raise ProtocolError('advanced settings save not verified')
        if self._model == PONG_MODEL:
            if 'downshift' not in result['settings'] or reply != readback:
                raise ProtocolError('PONG saved settings marker or ACK/readback mismatch')
        elif self._decode_advanced(reply) != result:
            raise ProtocolError('saved settings ACK/readback mismatch')
        return result

    def smoothing_set(self, mode, timeout=3.0, *, save=True):
        if mode not in ('stock', 'reduced'):
            raise CfgError('smoothing must be stock or reduced')
        selected = int(mode == 'reduced')
        ack = self._global_extension(abi.SMOOTHING, (selected,), write=True, reply_length=3)
        if ack[2] & 1 != selected:
            raise ProtocolError('smoothing request ACK mismatch')
        saved = self.save_advanced() if save else None
        deadline = time.monotonic() + timeout
        while True:
            result = self.smoothing_status()
            if result['requested'] != mode or result['failed']:
                raise ProtocolError('smoothing worker application failed')
            if not result['pending']:
                return dict(result, saved=saved) if save else result
            if time.monotonic() >= deadline:
                raise CfgError(('smoothing selection saved; ' if save else 'not saved; ') +
                               'sensor worker application is still pending')
            time.sleep(0.025)

    def fps_custom_status(self):
        data = self._global_extension(abi.FPS_CUSTOM, reply_length=12)
        requested, applied, pending = data[2:5]
        count = self.capabilities()["preset_count"]
        if pending not in (0, 1) or data[11] not in (0, 1) or any(
                i >= count and i != abi.CUSTOM_FPS_ID for i in (requested, applied)):
            raise ProtocolError("invalid custom FPS status flags/identifiers")
        from superlamzu.sensors.frame_timing import FIELDS, recipe
        wanted, actual = (dict(zip(FIELDS, data[a:a + 3])) for a in (5, 8))
        try:
            if requested == abi.CUSTOM_FPS_ID:
                recipe(wanted)
            if data[11]:
                recipe(actual)
        except ValueError as exc:
            raise ProtocolError(f"invalid custom FPS recipe: {exc}") from exc
        return dict(requested=requested, applied=applied, pending=bool(pending),
                    recipe=wanted, readback=actual, readback_valid=bool(data[11]),
                    readback_matches=bool(data[11]) and wanted == actual)

    def fps_custom_set(self, value):
        from superlamzu.sensors.frame_timing import recipe, FIELDS
        value = recipe(value)
        wanted = bytes(value[k] for k in FIELDS)
        ack = self._global_extension(abi.FPS_CUSTOM, wanted, write=True, reply_length=12)
        if ack[2] != abi.CUSTOM_FPS_ID or ack[5:8] != wanted:
            raise ProtocolError("custom FPS SET did not acknowledge the requested recipe")
        # Confirm the stored request. PONG reports application without SPI readback.
        result = self.fps_custom_status()
        if result["requested"] != abi.CUSTOM_FPS_ID or result["recipe"] != value:
            raise ProtocolError("custom FPS request did not independently read back")
        return result

    def fps_set(self, preset):
        preset = integer(preset, 0, 255, "FPS preset id")
        caps = self.require(abi.FPS)
        count = caps["preset_count"]
        if not count:
            raise ProtocolError("SLZ1 FPS advertises no presets")
        if preset >= count:
            if count == 1 and caps["flags"] & abi.F_FPS_CUSTOM:
                raise CfgError("FPS supports stock or fps-custom U SLOW FAST on this firmware")
            raise CfgError(f"FPS preset id must be 0..{count - 1} (0=stock)")
        data = self._global_extension(abi.FPS, (preset,), write=True, reply_length=6)
        result = self._decode_fps(data)
        if result["requested"] != preset:
            raise ProtocolError("SLZ1 FPS SET did not acknowledge the requested preset")
        # A pending request is successful queueing, not completed sensor SPI.
        result = self.fps_status()
        if result["requested"] != preset:
            raise ProtocolError("SLZ1 FPS request did not independently read back")
        return result

    def fps_presets(self):
        caps = self.require(abi.FPS)
        count = caps["preset_count"]
        if not count:
            raise ProtocolError("SLZ1 FPS advertises no presets")
        names = ("stock",)
        if count > 1:
            from superlamzu.sensors.fps import PRESETS, SUPPORTED_PRESET_COUNTS
            if count in SUPPORTED_PRESET_COUNTS:
                names = tuple(item[0] for item in PRESETS[:count])
        return dict(preset_count=count, stock_id=0, custom=bool(caps["flags"] & abi.F_FPS_CUSTOM),
                    presets=[dict(id=i, name=names[i] if i < len(names) else None) for i in range(count)])

    @staticmethod
    def _decode_lock(data):
        if data[2] not in (0, 1):
            raise ProtocolError("SLZ1 LOCK enabled must be 0 or 1")
        lead, effective = struct.unpack("<HH", data[3:])
        if lead > 499:
            raise ProtocolError("SLZ1 LOCK configured lead exceeds 499 us")
        if effective != (lead or 80):
            raise ProtocolError("SLZ1 LOCK effective lead disagrees with the configured/auto lead")
        return dict(enabled=bool(data[2]), lead_us=lead, effective_lead_us=effective)

    def lock_status(self):
        return self._decode_lock(self._global_extension(abi.LOCK, reply_length=7))

    def slot_sampling(self, mode=None):
        modes = {name: value for value, name in enumerate(abi.SLOT_MODES)}
        def exchange(value=None):
            raw = self._extension(0, abi.SLOT_SAMPLE, () if value is None else (value,),
                                  write=value is not None, reply_length=7)
            try:
                return abi.decode_slot_sample(raw), raw[3]
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc
        if mode is not None and mode not in modes:
            raise CfgError("invalid slot-sampling mode")
        result, backend = exchange()
        if mode is not None and not abi.SLOT_MODE_MASKS[backend] & (1 << modes[mode]):
            raise CfgError("requested sampling backend is not available on this target")
        if mode is not None and result['requested'] != mode:
            ack, ack_backend = exchange(modes[mode])
            if ack['requested'] != mode or ack_backend != backend:
                raise ProtocolError("slot-sampling SET did not acknowledge its request")
            result, confirmed_backend = exchange()
            if result['requested'] != mode or confirmed_backend != backend:
                raise ProtocolError("slot-sampling GET did not confirm its request")
        return result

    def set_lock(self, enabled, lead_us):
        enabled = _switch(enabled)
        lead_us = integer(lead_us, 0, 499, "LOCK lead us")
        data = self._global_extension(abi.LOCK, (int(enabled), lead_us & 255, lead_us >> 8),
                                      write=True, reply_length=7)
        result = self._decode_lock(data)
        if (result["enabled"], result["lead_us"]) != (enabled, lead_us):
            raise ProtocolError("SLZ1 LOCK SET reply disagrees with requested enabled/lead")
        return result

    def lock_switch(self, enabled):
        enabled = _switch(enabled)
        return self.set_lock(enabled, self.lock_status()["lead_us"])

    def lock_lead(self, us):
        us = integer(us, 0, 499, "LOCK lead us")
        return self.set_lock(self.lock_status()["enabled"], us)

    def lock_persistence(self):
        self.require(abi.LOCK)
        return self.advanced_persistence()

    def stats_page(self, page):
        page = integer(page, 0, (abi.STATS_BYTES - 1) // 32, "STATS page")
        caps = self.require(abi.STATS)
        if caps["stats_bytes"] != abi.STATS_BYTES:
            raise ProtocolError("SLZ1 STATS record size does not match the host ABI")
        size = min(32, abi.STATS_BYTES - page * 32)
        data = self._global_extension(abi.STATS, (page,), reply_length=3 + size)
        if data[2] != page:
            raise ProtocolError(f"SLZ1 STATS reply page {data[2]}, expected {page}")
        return data[3:]

    def stats_raw(self):
        return b"".join(self.stats_page(page) for page in range((abi.STATS_BYTES + 31) // 32))

    def stats(self):
        result = decode_stats_record(self.stats_raw())
        result['radio_outcome_semantics'] = (abi.RADIO_OUTCOME_SEMANTICS
            if self.capabilities()['flags'] & abi.F_RADIO_OUTCOMES else 'legacy-unverified')
        return result

    def stats_control(self, action):
        action = integer(action, 0, 2, "STATS action (0 off, 1 on, 2 reset)")
        data = self._global_extension(abi.STATS, (action,), write=True, reply_length=3)
        if data[2] not in (0, 1) or (action < 2 and data[2] != action):
            raise ProtocolError("SLZ1 STATS SET returned an incorrect counting state")
        return bool(data[2])

    def stats_switch(self, enabled):
        return self.stats_control(int(_switch(enabled)))

    def stats_reset(self):
        return self.stats_control(2)

    # Prevent accidental use of inherited Drako research/override transactions.
    def _research(self, *args, **kwargs):
        raise Unsupported("LOD research and arbitrary register operations are not part of this port")

    def sensor_value(self):
        raise Unsupported("SQUAL is not part of this port")

    def _db_req(self, *args, **kwargs):
        raise Unsupported("Drako global-override packets are not the SLZ1 ABI")

    def _stats_req(self, *args, **kwargs):
        raise Unsupported("Drako STATS/LOCK packets are not the SLZ1 ABI")

    def fps_apply(self, idx):
        raise Unsupported("direct Drako register application is unavailable; use fps_set to queue the target sensor worker")

    def hyperfps_apply(self, on):
        raise Unsupported("direct Drako hyper-FPS application is unavailable; use fps_set")


def _pong_nodes(pid, node=None):
    # Both original APP roles use the same vendor Feature collection.
    collection = bytes.fromhex('06 ff ff 09 00 a1 01 09 00 15 00 25 01 75 08 95 40 b1 02 c0')
    vid = pong_zero.USB_VID
    return [n for n in hid.find_nodes(vid, pid)
            if (n.vid, n.pid) == (vid, pid)
            and (collection in n.descriptor if n.exact else (n.usage_page, n.usage) == (0xFFFF, 0))
            and (node is None or n.path == node)]


class Receiver:
    """Receiver-local control; no mouse relay or profile operations."""

    def __init__(self, link, *, model=None):
        self.l = link
        self._model = model

    def hop_table(self, family, selection=None):
        wire_family = None if family == PONG_MODEL else family

        def transfer(value=None):
            nonlocal wire_family
            payload = (0, abi.CUSTOM5, *(() if value is None else value))
            command = abi.GET if value is None else abi.SET
            reply = self.l.xfer(native.pkt(0, len(payload), abi.GROUP, command, *payload))
            if (len(reply) < 6 or reply[2] != 0 or reply[3] > len(reply) - 6
                    or family == PONG_MODEL and reply[0] != 0xA1):
                raise ProtocolError('invalid receiver hop status')
            try:
                report = abi.decode_hop_status(reply[6:6+reply[3]])
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc
            if wire_family is None:
                wire_family = PONG_HOP_FAMILIES.get(self.l.pong_receiver_factory_version())
            if report['receiver'] != wire_family:
                raise ProtocolError('receiver hop family differs from selected model')
            if report['command_reason'] != 'ok':
                raise CfgError('receiver refused hop table: ' + report['command_reason'])
            return dict(report, receiver=family)

        current = transfer()
        if selection is None:
            return current
        base = abi.HOP_BASE_MHZ
        low = min(abi.HOP_PRESET_SELECTOR)
        wire = bytes(integer(f, base + low, base + abi.HOP_MAX, 'hop frequency (MHz)') - base
                     for f in selection)
        if wire == abi.HOP_PRESET_SELECTOR:
            actual = abi.HOP_PRESET_TABLE
        else:
            if any(f < abi.HOP_MIN for f in wire):
                raise CfgError(f'custom5 requires {base + abi.HOP_MIN}..{base + abi.HOP_MAX} MHz '
                               'or the exact five-value test selector')
            actual = wire
        requested = tuple(base + f for f in actual)
        if len(requested) not in (0, 5):
            raise CfgError('custom5 requires exactly five MHz values')
        if len(set(requested)) != len(requested):
            raise CfgError('custom5 frequencies must be unique')
        if requested:
            if not current['search_mhz']:
                raise CfgError('unknown-search-mode: the receiver has no current search frequencies')
            if any(abs(f - s) <= 2 for f in requested for s in current['search_mhz']):
                raise CfgError('near-search-channel: stay more than 2 MHz from both search frequencies')
        args = (int(bool(requested)), *wire)
        for outgoing, phase in ((args, 'acknowledgement'), (None, 'independent readback')):
            report = transfer(outgoing)
            if tuple(report['requested_mhz']) != requested:
                raise ProtocolError(f'receiver hop table {phase} mismatch')
            if tuple(report['saved_mhz']) != requested:
                raise ProtocolError(f'receiver saved hop table {phase} mismatch')
        return report

    def _fine(self, setpoint=None):
        if self._model == PONG_MODEL:
            raise Unsupported('fine-sof is not a PONG SUPER operation')
        payload = (0, abi.FINE_SOF) + (() if setpoint is None else (setpoint,))
        reply = self.l.xfer(native.pkt(
            0, len(payload), abi.GROUP, abi.GET if setpoint is None else abi.SET, *payload))
        if len(reply) < 13 or reply[3] != 7:
            raise ProtocolError("invalid receiver fine-SOF reply envelope")
        data = bytes(reply[6:13])
        if data[:3] != bytes((0, abi.FINE_SOF, abi.FINE_SOF_VERSION)):
            raise ProtocolError("unsupported receiver fine-SOF reply version")
        selected, active, drain, clock = data[3:]
        if selected != 0 and not 15 <= selected <= 50:
            raise ProtocolError("invalid receiver fine-SOF setpoint")
        if active not in (0, 1) or drain not in (0, 1) or clock not in range(4):
            raise ProtocolError("invalid receiver fine-SOF state")
        if active and (not selected or drain or clock != 2):
            raise ProtocolError("inconsistent receiver fine-SOF active state")
        return dict(version=abi.FINE_SOF_VERSION, setpoint_us=selected,
                    active=bool(active), draining=bool(drain),
                    clock_status=('idle', 'pending', 'held', 'error')[clock],
                    persistence='session-only')

    def fine_sof(self, setpoint=None):
        if setpoint is None:
            return self._fine()
        selected = 0 if str(setpoint).lower() == 'off' else integer(
            setpoint, 0, 50, 'fine-SOF setpoint')
        if selected != 0 and selected < 15:
            raise CfgError("fine-SOF setpoint must be off or 15..50 us")
        self._fine()  # Discover the receiver-local version before any write.
        result = self._fine(selected)
        if result['setpoint_us'] != selected:
            raise ProtocolError("receiver fine-SOF SET reply does not match the request")
        result = self._fine()
        if result['setpoint_us'] != selected:
            raise ProtocolError("receiver fine-SOF independent readback mismatch")
        return result


PROFILE_COMMANDS = frozenset({
    'caps', 'info', 'show', 'get', 'set', 'debounce-factory', 'debounce-set', 'debounce-status',
    'dpi', 'dpi-set', 'dpi-active', 'profile',
})
DEFAULT_SENSOR_COMMANDS = frozenset({
    'sensor-policy', 'wired-phase', 'slot-sampling', 'sensor-recipe', 'sync',
    'live-delta', 'link-policy', 'performance', 'advanced-record',
})
TIMING_COMMANDS = frozenset({
    'fps-custom', 'fps-custom-status', 'fps-hz', 'fps-list', 'fps-set', 'fps-status',
    'lock-lead', 'lock-off', 'lock-on', 'lock-set', 'lock-status',
    'path', 'save-advanced', 'saved-advanced',
    'smoothing-apply', 'smoothing-set', 'smoothing-status', 'tracking-set',
    'tracking-status',
})
RECEIVER_MOUSE_FAMILIES = {
    'thorn': 'thorn',
    'maya-x': 'lm20',
    'maya-s': 'lm20',
    PONG_MODEL: PONG_MODEL,
}
MODEL_COMMANDS = PROFILE_COMMANDS | TIMING_COMMANDS | DEFAULT_SENSOR_COMMANDS | {'fine-sof'}
PONG_DEBOUNCE = frozenset({'debounce-factory', 'debounce-set', 'debounce-status'})
PONG_CPI = frozenset({'dpi', 'dpi-set', 'dpi-active'})
PONG_LOD_SETTINGS = frozenset({'lod', 'lod-mm', 'lod-raw'})
PONG_COMMANDS = PONG_DEBOUNCE | PONG_CPI | frozenset({
    'advanced-record', 'caps', 'fps-custom', 'fps-custom-status', 'fps-hz', 'fps-list', 'fps-set',
    'fps-status', 'get', 'save-advanced', 'saved-advanced', 'sensor-recipe', 'set',
})


def _open_pong(pid, node):
    nodes = _pong_nodes(pid, node)
    if not nodes:
        raise CfgError(f"no matching PONG configuration interface ({pong_zero.USB_VID:04X}:{pid:04X})")
    if len(nodes) != 1:
        raise CfgError("multiple PONG configuration interfaces; specify --node from:\n" +
                       "\n".join(n.path for n in nodes))
    return hid.open_node(nodes[0])


def open_receiver(node=None, *, family=PONG_MODEL):
    if family != PONG_MODEL:
        raise CfgError('select the PONG ZERO receiver')
    return _open_pong(pong_zero.RECEIVER_APP_PID, node)


def open_sensor_mouse(identity, node=None):
    if identity != PONG_MODEL:
        raise CfgError('select the PONG ZERO mouse')
    return _open_pong(pong_zero.MOUSE_APP_PID, node)


def verify(read, wanted, name):
    got = native.settle(read, wanted)
    if got != wanted:
        raise ProtocolError(f"{name} mismatch: requested {wanted!r}, received {got!r}")
    return got


def _switch(value):
    if isinstance(value, bool):
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        return native.parse_bool(value)
    raise CfgError("switch must be on/off or 0/1")


def _preset(value):
    return 0 if str(value).lower() == "stock" else integer(value, 0, 255, "FPS preset id")


def _fps_text(m, status):
    def label(ident):
        return {0: "stock (0)", abi.CUSTOM_FPS_ID: "custom (255)"}.get(ident, str(ident))
    state = "queued, sensor apply pending" if status["pending"] else "no apply pending"
    return (f"requested={label(status['requested'])}, applied={label(status['applied'])}, "
            f"{state}; {m.advanced_persistence()}")


def _lock_text(m, status):
    lead = f"{status['lead_us']} us" if status["lead_us"] else "auto (0)"
    return (f"{'on' if status['enabled'] else 'off'}, lead={lead}, "
            f"effective lead={status['effective_lead_us']} us; {m.advanced_persistence()}")


def _advanced_print(m, op, result, as_json=False):
    if as_json:
        result = dict(result, advanced_saved=bool(m.capabilities()["flags"] & abi.F_ADV_SAVED),
                      persistence=m.advanced_persistence())
        print(json.dumps(result, sort_keys=True))
    else:
        print(_fps_text(m, result) if op == abi.FPS else _lock_text(m, result))


def _stats_print(m, *, as_json=False, page=None, raw=False):
    if page is not None:
        result = dict(page=page, raw_hex=m.stats_page(page).hex())
    elif raw:
        record = m.stats_raw()
        result = dict(record_bytes=len(record), raw_hex=record.hex(), snapshot_atomic=False)
    else:
        result = m.stats()
    if as_json:
        print(json.dumps(result, sort_keys=True))
    elif page is not None or raw:
        print(result["raw_hex"])
    else:
        print(f"STATS layout {result['layout_version']}; counting "
              f"{'on' if result['counting_enabled'] else 'off'}; multi-page live view")
        print(f"FPS requested={result['fps_requested']} applied={result['fps_applied']} "
              f"pending={int(result['fps_pending'])}; LOCK "
              f"{'on' if result['lock_enabled'] else 'off'}, lead={result['lead_us']} us; "
              f"{m.advanced_persistence()}")
        print(f"last phase capture={result['last_phase_capture_us']} us; "
              f"last connected={int(result['last_connected'])}; "
              f"last slot state={result['last_slot_state']}")
        print(f"radio outcomes={result['radio_outcome_semantics']}; "
              "legacy-unverified counters do not establish response or loss rates")
        for name, value in result["counters"].items():
            print(f"  {name}: {value}")


def _db_text(values):
    return " ".join(f"{key}={ms}ms" for key, ms in zip(abi.DB_NAMES, values))


def _caps_text(caps):
    names = [name for bit, name in FEATURE_NAMES.items() if caps["flags"] & bit]
    return f"SLZ1 API {caps['api']}; features: {', '.join(names) or 'none'}; " \
           f"profiles={caps['profiles']}; CPI max={caps['cpi_max']}" + (
               f"; CPI step={caps['cpi_step']}" if 'cpi_step' in caps else "")


def _read_setting(m, name):
    if name in PONG_LOD_SETTINGS:
        code = m.lod_raw()
        return f"0x{code:02X}" if name == "lod-raw" else _pong_lod_text(code)
    if name == "fps":
        return _fps_text(m, m.fps_status())
    if name == "debounce":
        return _db_text(m.debounce_values())
    if name.startswith("debounce-") and name[9:] in abi.DB_NAMES:
        return m.debounce_values()[abi.DB_NAMES.index(name[9:])]
    raise Unsupported(f"{name} is not a PONG SUPER setting")


def _set_setting(m, name, values):
    if name in PONG_LOD_SETTINGS:
        if len(values) != 1:
            raise CfgError(f"{name} takes one value")
        if name == "lod-raw":
            try:
                code = int(values[0], 0)
            except ValueError:
                raise CfgError("LOD code must be a byte, e.g. 0x8A") from None
        else:
            code = _pong_lod_code(values[0], estimate=name == "lod-mm")
        m.set_lod_raw(code)
        verify(m.lod_raw, code, name)
        print(f"{name}: {_pong_lod_text(code)} OK")
    elif name == "fps":
        if len(values) != 1:
            raise CfgError("fps takes stock or one timing ID; use fps-custom for custom timing")
        _advanced_print(m, abi.FPS, m.fps_set(_preset(values[0])))
    elif name == "debounce":
        wanted = abi.DB_FACTORY if values == ["factory"] else values
        print(_db_text(m.set_debounce(wanted)))
    elif name.startswith("debounce-") and name[9:] in abi.DB_NAMES:
        if len(values) != 1:
            raise CfgError(f"{name} takes one integer ms value")
        print(_db_text(m.debounce_set(name[9:], values[0])))
    else:
        raise Unsupported(f"{name} is not a PONG SUPER setting")


def _cpi_stage(token):
    try:
        pair = native.parse_stage(token)
    except ValueError:
        raise CfgError(f"invalid CPI stage {token!r}") from None
    return tuple(integer(v, 1, abi.EQUIVALENT_CPI_MAX, "CPI") for v in pair)


def _set_dpi(m, tokens):
    wanted = [_cpi_stage(v) for v in tokens]
    active = m.active_stage()
    m.set_stages(wanted)
    verify(m.stages, wanted, "CPI stages")
    if active > len(wanted):
        m.set_active_stage(1)
        verify(m.active_stage, 1, "active stage")
    print("CPI stages:", " ".join(map(native.fmt_stage, wanted)), "OK")


def _pong_lod_args(a):
    return a.cmd in ('get', 'set') and a.name in PONG_LOD_SETTINGS


def _validate_pong_args(a):
    if a.cmd not in PONG_COMMANDS:
        raise Unsupported(f"{a.cmd} is not a PONG SUPER operation")
    if a.cmd == 'advanced-record' and a.action == 'export':
        raise Unsupported('PONG records support raw backup and restore only')
    debounce = a.cmd in PONG_DEBOUNCE
    lod = _pong_lod_args(a)
    if a.cmd in ('get', 'set'):
        name = a.name
        debounce = name in ('debounce', *('debounce-' + n for n in abi.DB_NAMES))
        if not debounce and not lod and name != 'fps':
            raise Unsupported(f"{name} is not a PONG SUPER setting")
    if debounce and a.profile is None:
        raise CfgError("PONG debounce requires an explicit --profile 1..3")
    if a.cmd in PONG_CPI and a.via == 'receiver':
        raise Unsupported("PONG CPI writes require a direct USB connection")
    if lod and a.via == 'receiver' and a.profile is None:
        raise CfgError("PONG LOD through a receiver requires --profile 1..3")
    if not debounce and not lod and a.cmd not in PONG_CPI and a.profile is not None:
        raise CfgError(f"{a.cmd} is global; omit --profile")


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        if message.startswith('argument cmd: invalid choice: '):
            cmd = message.removeprefix('argument cmd: invalid choice: ').split(' (choose from ', 1)[0]
            raise Unsupported(f'{cmd} is not a PONG SUPER operation')
        raise CfgError(message)


def build_parser():
    ap = _Parser(prog='python -m superlamzu cfg', description=__doc__)
    ap.add_argument('--via', choices=('wired', 'auto', 'receiver'), default='wired',
                    help='receiver uses the linked mouse route for supported settings')
    ap.add_argument('--node', help='select the path listed by cfg list')
    ap.add_argument('--backend', choices=('auto', 'hidapi'))
    ap.add_argument('--profile', type=profile_number, metavar='1..3')
    ap.add_argument('--mouse', metavar=PONG_MODEL, help='PONG ZERO mouse APP identity')
    ap.add_argument('--delay', type=float, default=0.02)
    ap.add_argument('-v', '--verbose', action='store_true')
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name, help_text in {
        'list': 'list matching PONG ZERO configuration interfaces',
        'debounce-status': 'read all four debounce values for the selected profile',
        'debounce-factory': 'restore the four standard debounce values in the selected profile',
        'fps-list': 'list timing options reported by the mouse',
        'fps-custom-status': 'read requested timing and sensor worker status',
        'save-advanced': 'save the current FPS and sensor recipe choices',
        'saved-advanced': 'read the saved advanced settings',
    }.items():
        sub.add_parser(name, help=help_text)
    for name, help_text in {
        'caps': 'read SUPER firmware capabilities',
        'fps-status': 'read selected and applied timing mode',
        'fps-set': 'set stock timing; use fps-custom for custom timing',
    }.items():
        op = sub.add_parser(name, help=help_text)
        op.add_argument('--json', action='store_true')
        if name == 'fps-set':
            op.add_argument('preset')
    get = sub.add_parser('get', help='read lod, lod-mm, lod-raw, debounce or fps')
    get.add_argument('name')
    put = sub.add_parser('set', help='change lod, lod-mm, lod-raw, debounce or fps')
    put.add_argument('name')
    put.add_argument('values', nargs='+')
    db = sub.add_parser('debounce-set', help='update selected debounce fields (0..255 ms)')
    for key in abi.DB_NAMES:
        db.add_argument('--' + key)
    custom = sub.add_parser('fps-custom', help='apply custom timing; equal multipliers give fixed FPS')
    custom.add_argument('values', type=int, nargs=3, metavar=('U', 'SLOW', 'FAST'))
    hz = sub.add_parser('fps-hz', help='choose timing from one or two theoretical frame rates')
    hz.add_argument('minimum', type=int)
    hz.add_argument('maximum', nargs='?', type=int)
    hz.add_argument('--preview', action='store_true', help='show the estimate without opening a device')
    recipe = sub.add_parser('sensor-recipe', help='read or update PAW3950 recipe fields')
    for key, names in abi.RECIPE_FIELDS.items():
        recipe.add_argument('--' + key.replace('_', '-'), choices=[name for name in names if name])
    record = sub.add_parser('advanced-record', help='back up or restore the 16-byte advanced record')
    record.add_argument('action', choices=('backup', 'restore'))
    record.add_argument('path', help='JSON path')
    hop = sub.add_parser('hop-table', help='set and save the receiver hop table for its next link')
    hop.add_argument('--receiver', choices=(PONG_MODEL,), required=True)
    hop.add_argument('mode', nargs='?', choices=('stock', 'custom5'))
    hop.add_argument('mhz', nargs='*', type=int, metavar='MHz')
    dpi = sub.add_parser('dpi', help='apply 1..6 CPI stages over direct USB')
    dpi.add_argument('stages', nargs='+')
    ds = sub.add_parser('dpi-set', help='replace one CPI stage')
    ds.add_argument('value')
    ds.add_argument('--stage', type=int)
    ds.add_argument('--activate', action='store_true')
    da = sub.add_parser('dpi-active', help='activate a CPI stage')
    da.add_argument('stage', type=int)
    for op in sub.choices.values():
        op.add_argument('--mouse', dest='command_mouse', metavar=PONG_MODEL,
                        help='PONG ZERO mouse APP identity')
    return ap


def main(argv=None):
    try:
        a = build_parser().parse_args(argv)
        if a.mouse and a.command_mouse and a.mouse != a.command_mouse:
            raise CfgError('conflicting --mouse selections')
        model = a.mouse or a.command_mouse
        if model not in (None, PONG_MODEL):
            raise CfgError('select --mouse pong-zero')
        if not math.isfinite(a.delay) or a.delay < 0:
            raise CfgError('delay must be a finite nonnegative number')
        receiver_mouse = a.via == 'receiver'
        if a.cmd in PONG_COMMANDS:
            _validate_pong_args(a)
        if a.cmd == 'fps-hz':
            from superlamzu.sensors.frame_timing import NOMINAL, choose_hz, describe
            selected = choose_hz(a.minimum, a.maximum)
            if a.preview:
                print(json.dumps(dict(describe(selected, NOMINAL), estimate_basis='shared-nominal',
                                      measured=False)))
                return 0
        if a.backend:
            hid.set_backend(a.backend)
        if a.cmd == 'list':
            if a.profile is not None:
                raise CfgError('list is global; omit --profile')
            pid = pong_zero.RECEIVER_APP_PID if receiver_mouse else pong_zero.MOUSE_APP_PID
            nodes = _pong_nodes(pid, a.node)
            for node in nodes:
                print(node.describe())
            if not nodes:
                print(f'no PONG ZERO APP configuration interfaces ({pong_zero.USB_VID:04X}:{pid:04X})')
            return 0
        if a.cmd == 'hop-table':
            if not receiver_mouse or a.profile is not None:
                raise CfgError('hop-table requires --via receiver and no --profile')
            if (a.mode == 'custom5' and len(a.mhz) != 5) or (a.mode != 'custom5' and a.mhz):
                raise CfgError('use custom5 followed by five MHz values, or stock with none')
            dev = open_receiver(a.node, family=PONG_MODEL)
            try:
                link = Link(dev, a.delay, a.verbose)
                link.require_pong_version(0)
                receiver = Receiver(link, model=PONG_MODEL)
                result = receiver.hop_table(PONG_MODEL, None if a.mode is None else a.mhz)
                print(json.dumps(result, sort_keys=True))
            finally:
                dev.close()
            return 0
        if receiver_mouse and not model:
            raise CfgError('--via receiver requires an explicit --mouse pong-zero')
        dev = (open_receiver(a.node, family=PONG_MODEL) if receiver_mouse else
               open_sensor_mouse(PONG_MODEL, a.node))
        try:
            link = (MouseRelayLink(dev, a.delay, a.verbose, PONG_MODEL, PONG_MODEL) if receiver_mouse else
                    Link(dev, a.delay, a.verbose))
            m = Mouse(link, 2 if receiver_mouse else 0, a.profile, model=PONG_MODEL)
            link.require_pong_version(0)
            m.capabilities()  # Relay validates the binding and active target2 SUPER version.
            if (a.cmd in PONG_CPI or _pong_lod_args(a)) and a.profile is None:
                m._profile = profile_number(m.active_profile())
            if a.cmd == 'caps':
                caps = m.capabilities()
                print(json.dumps(caps, sort_keys=True) if a.json else _caps_text(caps))
            elif a.cmd == 'get':
                print(_read_setting(m, a.name))
            elif a.cmd == 'set':
                _set_setting(m, a.name, a.values)
            elif a.cmd == 'debounce-status':
                print(f'profile {m.profile}:', _db_text(m.debounce_values()))
            elif a.cmd == 'debounce-factory':
                print(_db_text(m.set_debounce(abi.DB_FACTORY)))
            elif a.cmd == 'debounce-set':
                changed = {key: integer(getattr(a, key), 0, 255, key + ' ms')
                           for key in abi.DB_NAMES if getattr(a, key) is not None}
                if not changed:
                    raise CfgError('give at least one of --pre --post --plock --relock')
                values = list(m.debounce_values())
                for key, value in changed.items():
                    values[abi.DB_NAMES.index(key)] = value
                print(_db_text(m.set_debounce(values)))
            elif a.cmd == 'fps-status':
                _advanced_print(m, abi.FPS, m.fps_status(), a.json)
            elif a.cmd == 'fps-set':
                _advanced_print(m, abi.FPS, m.fps_set(_preset(a.preset)), a.json)
            elif a.cmd == 'fps-custom':
                print(json.dumps(m.fps_custom_set(dict(zip(('unit', 'slow', 'fast'), a.values)))))
            elif a.cmd == 'fps-hz':
                print(json.dumps(m.fps_custom_set(selected)))
            elif a.cmd == 'fps-custom-status':
                print(json.dumps(m.fps_custom_status()))
            elif a.cmd == 'fps-list':
                info = m.fps_presets()
                print(f"preset_count={info['preset_count']} (includes 0=stock)")
                for preset in info['presets']:
                    print(f"{preset['id']}: {preset['name'] or 'numeric id'}")
                if info.get('custom'):
                    print('Custom: fps-custom U SLOW FAST')
            elif a.cmd == 'sensor-recipe':
                print(json.dumps(m.sensor_recipe(**{key: getattr(a, key) for key in abi.RECIPE_FIELDS}),
                                 sort_keys=True))
            elif a.cmd == 'save-advanced':
                print(json.dumps(m.save_advanced()))
            elif a.cmd == 'saved-advanced':
                print(json.dumps(m.saved_advanced()))
            elif a.cmd == 'advanced-record':
                from .record_tools import run
                print(json.dumps(run(m, PONG_MODEL, a.action, a.path), sort_keys=True))
            elif a.cmd == 'dpi':
                _set_dpi(m, a.stages)
            elif a.cmd == 'dpi-set':
                value = _cpi_stage(a.value)
                stages, active = m.stages(), m.active_stage()
                idx = active if a.stage is None else a.stage
                idx = integer(idx, 1, len(stages), 'stage')
                stages[idx - 1] = value
                m.set_stages(stages)
                verify(m.stages, stages, 'CPI stages')
                if a.activate:
                    m.set_active_stage(idx)
                    verify(m.active_stage, idx, 'active stage')
                print(f'stage {idx}: {native.fmt_stage(value)} OK')
            elif a.cmd == 'dpi-active':
                stage = integer(a.stage, 1, len(m.stages()), 'stage')
                m.set_active_stage(stage)
                verify(m.active_stage, stage, 'active stage')
                print(f'active stage: {stage} OK')
        finally:
            dev.close()
        return 0
    except Unsupported as exc:
        print(f'unsupported: {exc}', file=sys.stderr)
        return 3
    except (CfgError, OSError, RuntimeError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
