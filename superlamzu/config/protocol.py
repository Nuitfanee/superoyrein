"""SLZ1 extension ABI, independent of HyperDrako's global-override protocol.

64-byte report: [3] payload length, [4] group 1, [5] SET 0x16 / GET 0x96.
Payload starts at [6]: profile (1..3 for DB, 0 for global operations), operation,
then arguments. Unknown operations are rejected without side effects.
"""
import json
from pathlib import Path
import struct

SUPER = json.loads(Path(__file__).with_name('super_features.json').read_text('utf8'))

MAGIC = b"SLZ1"
API_VERSION = 1
GROUP = 1
SET = 0x16
GET = 0x96
CAPS, DEBOUNCE, FPS, LOCK, STATS = range(5)
FPS_CUSTOM = 5
# Operations 6 and 11 are reserved; retired operation numbers are never reused.
SMOOTHING, SAVE_ADVANCED = 7, 8
IDLE_TRACKING = 9
MOTION_PATH = 10
OPTICAL_CLICK = 12
CHANNELS = 13
# Receiver-local operation, discovered through its own versioned reply.
# The existing mouse capability bitmap remains LE16 and is not reinterpreted.
FINE_SOF = 14
FINE_SOF_VERSION = 1
LIVE_DELTA, LIVE_DELTA_VERSION = 16, 2
PRODUCT_VERSION = 23
CUSTOM5, CUSTOM5_VERSION = 17, 6
SLOT_SAMPLE, SLOT_SAMPLE_VERSION = 18, 2
SLOT_MODES = ('legacy', 'slot', 'plock-first', 'slot-first')
SLOT_MODE_MASKS = {1: 0b0011, 2: 0b0101, 3: 0b1011}
SLOT_SENSOR_RECIPE = 10
SLOT_REASONS = ('waiting', 'tracking', 'lock-off', 'rate-or-divider', 'wireless-link',
                'motion-sync', 'native-configuration', 'lead', 'radio-grid', 'direct-path',
                'sensor-recipe')


def decode_slot_sample(raw):
    v=bytes(raw)
    if (len(v)!=7 or v[:3]!=bytes((0,SLOT_SAMPLE,SLOT_SAMPLE_VERSION))
            or v[3] not in SLOT_MODE_MASKS or v[4]>=len(SLOT_MODES)
            or not SLOT_MODE_MASKS[v[3]] & (1 << v[4])
            or v[5]>=len(SLOT_REASONS) or (v[4]==0 and v[5]!=0)
            or (not 52<=v[6]<=117 if v[5]==1 and v[3]&1 else v[6]!=0)):
        raise ValueError('invalid slot-sampling status or version')
    return dict(requested=SLOT_MODES[v[4]],
                backend='native/plock-first' if v[3]==2 else 'rf-referenced',
                last_reference=SLOT_REASONS[v[5]], lead_us=v[6] or None,
                persistent=v[3] != 1)


HOP_BASE_MHZ, HOP_MIN, HOP_MAX = 2400, 3, 80
HOP_PRESET_SELECTOR = bytes((1, 2, 3, 4, 5))
HOP_PRESET_TABLE = bytes((92, 100, 84, 96, 88))
HOP_STATUS_BYTES = 25
HOP_ROWS = {
    'thorn': ((25,15,19,14,24,20),(45,54,59,55,64,60,65),(75,78,69,76,70,74,77),
              (7,4,8,5,9,6,10),(29,39,35,40,34,44,49)),
    'lm20': ((19,20,22,24,25,26),(43,45,47,50,54,55,56),(4,5,6,7,17,18,21),
             (28,29,31,44,46,48,49),(69,70,74,75,76,77,78)),
}
HOP_FAMILIES = {1:'thorn',2:'lm20'}
HOP_SEARCH_MODE_COUNTS = {'thorn': 2, 'lm20': 4}
HOP_REASONS = {0: 'ok', 2: 'near-search-channel',
               3: 'unknown-search-mode', 4: 'out-of-range', 5: 'duplicate-frequency',
               6: 'storage-failure'}


def decode_live_delta(data):
    v = bytes(data)
    # The public v2 reply can set its trailing byte when aggregation is off.
    if (len(v) != 5 or v[:3] != bytes((0, LIVE_DELTA, LIVE_DELTA_VERSION))
            or v[3:] not in (b'\0\0', b'\1\0', b'\0\1')):
        raise ValueError('invalid live-delta status or version')
    return dict(enabled=bool(v[3]), persistence='advanced-save')


def decode_hop_status(data):
    v = bytes(data)
    if (len(v) != HOP_STATUS_BYTES or v[:3] != bytes((0, CUSTOM5, CUSTOM5_VERSION))
            or v[3] not in HOP_FAMILIES):
        raise ValueError('unsupported receiver hop-table envelope or version')
    version, family = v[2], HOP_FAMILIES[v[3]]
    custom, last, rejection = v[4:7]
    requested, active, search, saved = v[7:12], v[12:17], v[17:19], v[20:]

    def in_rows(value):
        return all(f in row for f, row in zip(value, HOP_ROWS[family]))

    def free_five(value):
        return len(set(value)) == 5 and all(HOP_MIN <= f <= HOP_MAX for f in value)

    def mhz(value):
        return [HOP_BASE_MHZ + f for f in value] if any(value) else []

    def selectable(value):
        return free_five(value) or value == HOP_PRESET_TABLE

    reasons = (0, 2, 3, 4, 5)
    if any(search) and v[19] >= HOP_SEARCH_MODE_COUNTS[family]:
        raise ValueError('invalid receiver search mode for populated search frequencies')
    if (custom not in (0, 1) or last not in (*reasons, 16, 32)
            or rejection not in HOP_REASONS
            or bool(custom) != any(requested) or (custom and not selectable(requested))
            or (last == 16 and not selectable(active)) or (last == 32 and any(active))
            or (last not in (16, 32) and (last or any(active)) and not in_rows(active))
            or (any(saved) and not selectable(saved))
            or (any(search) and not all(2 <= f <= 80 for f in search))):
        raise ValueError('invalid receiver hop-table state')
    return dict(receiver=family, version=version, persistent=True,
                  requested='custom5' if custom else 'stock', requested_mhz=mhz(requested),
                  active=('generating' if last == 32 else 'custom5' if last == 16
                          else 'stock' if any(active) else 'not-generated'),
                  active_mhz=mhz(active),
                  generation_reason='in-progress' if last == 32 else HOP_REASONS[0 if last == 16 else last],
                  command_reason=HOP_REASONS[rejection], search_mode=v[19], search_mhz=mhz(search),
                  frequency_range_mhz=[HOP_BASE_MHZ + HOP_MIN, HOP_BASE_MHZ + HOP_MAX],
                  saved='custom5' if any(saved) else 'stock', saved_mhz=mhz(saved),
                  test_table_mhz=mhz(HOP_PRESET_TABLE))


# Mouse-local; discovery is a versioned GET, not a CAPS bit.
SENSOR_TUNE = 15  # Reserved operation number.
TUNE_CE_LITE = 4
SENSOR_POLICY, SENSOR_POLICY_VERSION = 22, 1
SENSOR_RECIPE, SENSOR_RECIPE_VERSION = SUPER['operations']['recipe'], SUPER['version']
LINK_POLICY, LINK_POLICY_VERSION = SUPER['operations']['link'], SUPER['version']
PONG_LINK_DIAGNOSTICS = 1
PONG_MOUSE_LINK_DIAGNOSTICS = 2
(
    PONG_RF_GRID_NONE, PONG_RF_GRID_ENTRY_CC3, PONG_RF_GRID_CAPTURE, PONG_RF_GRID_LAYOUT,
    PONG_RF_GRID_INTERVAL, PONG_RF_GRID_POST_CC3, PONG_RF_GRID_EXPIRED, PONG_RF_GRID_GRTC,
) = range(8)
PONG_RF_GRID_DETAILS = ('none', 'entry-cc3-pending', 'capture-invalid', 'timer-grid', 'interval',
                        'post-native-cc3-pending', 'reference-expired', 'grtc-epoch')
SYNC, SYNC_VERSION = SUPER['operations']['sync'], SUPER['version']
SYNC_STATES = ('off', 'capture', 'locked', 'fallback')
RECIPE_FIELDS = {k: SUPER['recipe'][k] for k in ('landing', 'high_dpi', 'deadzone', 'downshift')}
RECIPE_STATES = ('stock', 'pending', 'verified', 'failed', 'page-fault')
EQUIVALENT_CPI_MAX = 42000
TUNE_FIX_AB = 1
POLICY_MASK = TUNE_FIX_AB | TUNE_CE_LITE
POLICY_DEFAULT = TUNE_FIX_AB | TUNE_CE_LITE
TUNE_STATES = ('idle', 'pending', 'checked', 'failed')
# Retired operation; aliases remain for offline decoding of historical captures.
SENSOR_RUN, SENSOR_RUN_VERSION = 19, 1
RUN_REASONS = ('off', 'pending', 'held', 'disconnected', 'mode', 'surface', 'suspended', 'spi')
WIRED_PHASE, WIRED_PHASE_VERSION = 20, 1


def decode_recipe(raw):
    if len(raw) != 13 or bytes(raw[:3]) != bytes((0, SENSOR_RECIPE, SENSOR_RECIPE_VERSION)):
        raise ValueError('invalid sensor recipe reply')
    caps, effect, control, state, mode = raw[3:8]
    indices = (effect & 7, (effect >> 3) & 7, effect >> 6, control)
    if not caps or caps & ~0x2F or control > 1 or mode & 128 or raw[12] > 1:
        raise ValueError('reserved recipe bits')
    try:
        wanted = {k: names[n] for (k, names), n in zip(RECIPE_FIELDS.items(), indices, strict=True)}
        if None in wanted.values():
            raise ValueError('reserved recipe choice')
        return dict(version=SENSOR_RECIPE_VERSION, capabilities=caps, requested=wanted,
                    state=RECIPE_STATES[state], mode=mode >> 4, variant=mode & 15,
                    ce_lite=bool(raw[12]), generation=int.from_bytes(raw[8:12], 'little'))
    except IndexError as exc:
        raise ValueError('invalid recipe choice or status') from exc


def encode_recipe(wanted):
    if wanted.keys() != RECIPE_FIELDS.keys() or any(wanted[k] is None for k in RECIPE_FIELDS):
        raise ValueError('reserved recipe choice')
    land, high, dead, down = (names.index(wanted[k]) for k, names in RECIPE_FIELDS.items())
    return SENSOR_RECIPE_VERSION, land | high << 3 | dead << 6, down


WIRED_PHASE_REASONS = ('off', 'waiting-stream', 'tracking', 'transport', 'rate', 'timer')
SYNC_SENSOR_RECIPE = 6
SYNC_REASONS = (*WIRED_PHASE_REASONS, 'sensor-recipe')
# Operation 21 is reserved.


def decode_sync(raw):
    data = bytes(raw)
    if len(data) != 8 or data[:3] != bytes((0, SYNC, SYNC_VERSION)):
        raise ValueError('unsupported sync envelope/version')
    enabled, state, reason = data[3:6]
    lead = int.from_bytes(data[6:], 'little')
    if (enabled > 1 or state >= len(SYNC_STATES) or bool(state) != bool(enabled)
            or reason >= len(SYNC_REASONS) or lead != 65535 and not 1 <= lead <= 499
            or reason == SYNC_SENSOR_RECIPE and (state != 3 or lead != 65535)):
        raise ValueError('invalid sync state or lead')
    return dict(version=SYNC_VERSION, enabled=bool(enabled), state=SYNC_STATES[state],
                reason=SYNC_REASONS[reason], lead_us=None if lead == 65535 else lead)


def decode_wired_phase(raw):
    raw = bytes(raw)
    if len(raw) != 6 or raw[:3] != bytes((0, WIRED_PHASE, WIRED_PHASE_VERSION)):
        raise ValueError('unsupported wired-phase envelope/version')
    request, reason, owns = raw[3:]
    if request > 1 or owns > 1 or reason >= len(WIRED_PHASE_REASONS) or bool(reason) != bool(request):
        raise ValueError('invalid wired-phase state')
    return dict(version=WIRED_PHASE_VERSION, requested=bool(request), active=reason == 2,
                state=WIRED_PHASE_REASONS[reason], corrected_period=bool(owns),
                lead_us=80, max_step_us=2)


def decode_sensor_run(raw):
    raw = bytes(raw)
    if len(raw) != 6 or raw[:3] != bytes((0, SENSOR_RUN, SENSOR_RUN_VERSION)):
        raise ValueError('unsupported sensor RUN envelope/version')
    request, status, owned = raw[3:]
    if (request > 1 or owned > 1 or status >= len(RUN_REASONS)
            or status in (2, 3, 4, 5) and not request or status == 0 and (request or owned)
            or status == 6 and not (request or owned)):
        raise ValueError('invalid sensor RUN state')
    return dict(version=SENSOR_RUN_VERSION, requested=bool(request), active=status == 2,
                state=RUN_REASONS[status], restoring=bool(owned and not request))


def decode_sensor_policy(raw, *, model=None):
    raw = bytes(raw)
    if len(raw) != 8 or raw[:3] != bytes((0, SENSOR_POLICY, SENSOR_POLICY_VERSION)):
        raise ValueError('unsupported sensor options envelope/version')
    support, requested, active, state, recipe = raw[3:]
    mode, variant = divmod(recipe, 16)
    pong = model == 'PONG_ZERO'
    recipe_valid = recipe in (0x11, 0x21, 0x31, 0x41, 0x42, 0x53) if pong else (
        mode in (1, 2, 3, 4, 6, 7) and variant in (1, 2, 3))
    if (not support or support & ~POLICY_MASK or requested & ~support or active & ~requested
            or state >= len(TUNE_STATES) or (state != 2 and active)
            or (recipe and not recipe_valid)
            or (state in (2, 3) and not recipe) or (not state and (requested or recipe))):
        raise ValueError('invalid sensor-tune state')
    eligible = TUNE_FIX_AB if recipe_valid else 0
    ce_recipe = recipe == 0x41 if pong else mode in (6, 7) and variant in (1, 2)
    if ce_recipe:
        eligible |= TUNE_CE_LITE
    if active & ~eligible:
        raise ValueError('sensor-tune active bits do not belong to the reported recipe')
    return dict(version=SENSOR_POLICY_VERSION, supported=support, requested=requested,
                active=active, state=TUNE_STATES[state], mode=mode or None,
                variant=variant or None)


F_DB, F_B, F_FPS, F_STATS, F_LOCK, F_ADV_SAVED, F_A = (1 << i for i in range(7))
F_FPS_CUSTOM = 1 << 7
# Capability bits 8 and 12 are reserved.
F_SMOOTHING = 1 << 9
F_IDLE_TRACKING = 1 << 10
F_MOTION_PATH = 1 << 11
F_OPTICAL_CLICK = 1 << 13  # Legacy capability; current firmware never advertises it.
F_CHANNELS = 1 << 14
# Corrected receive-window outcomes; absent on older, misclassified FULLs.
F_RADIO_OUTCOMES = 1 << 15
RADIO_OUTCOME_SEMANTICS = 'receiver-window-v1'
# Explicit save keeps existing FPS/LOCK SET operations session-only unless saved.
ADV_MAGIC = b'SLZ2'
ADV_RECORD_VERSION = 5
ADV_RECORD_SLOT_VERSION = 7
ADV_RECORD_LIVE_VERSION = 8
ADV_RECORD_BYTES = 16


def decode_channels(raw):
    """Legacy four-hop diagnostics or explicit MAYA five-hop v1 snapshot."""
    import struct
    raw = bytes(raw)
    if len(raw) not in (28, 36) or raw[:2] != bytes((0, CHANNELS)) or raw[2] not in (0, 1):
        raise ValueError('invalid channel diagnostic envelope')
    if len(raw) == 28:
        if raw[3] != 0:
            raise ValueError('invalid legacy channel diagnostic status')
        count, start = 4, 4
    else:
        if raw[3:6] != bytes((1, 5, 0)) or raw[35] != 0:
            raise ValueError('invalid five-hop diagnostic version/count/reserved byte')
        count, start = 5, 6
    end = start + (count + 1) * 2
    hops = end + (count + 1) * 2
    return dict(enabled=bool(raw[2]), sent=list(struct.unpack(f'<{count+1}H', raw[start:end])),
                missed=list(struct.unpack(f'<{count+1}H', raw[end:hops])),
                hops=list(raw[hops:hops+count]), unknown_bucket=count,
                counter_bits=16, snapshot_atomic=True)

CUSTOM_FPS_ID = 255
PROFILE_COUNT = 3
NATIVE_CPI_MAX = 40000
LOD_PRESETS = (("0.7", 0x87), ("1", 0x01), ("1.3", 0x13),
               ("1.5", 0x15), ("1.7", 0x17))
DB_NAMES = ("pre", "post", "plock", "relock")
DB_FACTORY = (0, 2, 20, 20)
STATS_BYTES = 188


def capabilities(flags, preset_count=0, *, cpi_max=NATIVE_CPI_MAX):
    """Reply: magic[4], API, flags LE16, profiles, max CPI LE16, stats bytes, presets."""
    return MAGIC + struct.pack("<BHBHBB", API_VERSION, flags, PROFILE_COUNT,
                               cpi_max, STATS_BYTES if flags & F_STATS else 0,
                               preset_count)


def decode_capabilities(data):
    if len(data) != 12 or data[:4] != MAGIC:
        raise ValueError("not an SLZ1 capability reply")
    version, flags, profiles, cpi, stats_bytes, presets = struct.unpack("<BHBHBB", data[4:])
    if version != API_VERSION:
        raise ValueError(f"unsupported SLZ1 API version {version}")
    return dict(api=version, flags=flags, profiles=profiles, cpi_max=cpi,
                stats_bytes=stats_bytes, preset_count=presets)
