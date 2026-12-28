"""Stable configuration fields and legacy counter layout."""
from superlamzu.targets.target import ADV_BYTES

# First 16 bytes are live configuration/recovery state; reset never clears them.
VERSION, ENABLED, LOCK_ON, FPS, LEAD, LAST = 0, 1, 2, 3, 4, 6
APPLIED, PENDING, LAST_CONN, LAST_POST = 8, 9, 10, 11
LOCK_OWNS = 12
CUSTOM_REQUEST = 13  # U, slow, fast; retained by a counter reset
COUNTER_START = 16
FIELDS = (
    'ticks', 'not_ready', 'health_skip', 'health_trip', 'last_bad_status',
    'reads_started', 'read_start_fail', 'spi_ok', 'spi_bad', 'reinit',
    'samples', 'samples_motion', 'tx_queued', 'tx_full',
    'slot_ends', 'acked', 'no_ack', 'hops', 'link_lost', 'link_up',
    'tx_attempts', 'idle_slots', 'miss_run', 'max_miss_run',
    'lock_adjust', 'lock_skip', 'lock_rescue',
    'phase_count', 'phase_sum_us', 'phase_max_us', 'period_us',
    'phase_bin0', 'phase_bin1', 'phase_bin2', 'phase_bin3',
    'phase_bin4', 'phase_bin5', 'phase_bin6', 'phase_bin7',
    'fps_apply', 'fps_fail', 'capture_fail', 'reserved',
)
OFF = {name: COUNTER_START + i * 4 for i, name in enumerate(FIELDS)}
assert COUNTER_START + len(FIELDS) * 4 == ADV_BYTES

def inc(name, base='r4', tmp='r0'):
    off = OFF[name]
    return [f'ldr {tmp},[{base},#{off}]', f'adds {tmp},#1',
            f'str {tmp},[{base},#{off}]']


def without_diagnostic_counters(lines):
    """Remove generated counter increments, preserving control-state stores."""
    sequences = [inc(name) for name in OFF]
    sequences += [inc(name, 'r4', 'r3') for name in OFF]
    result = list(lines)
    for sequence in sequences:
        i = 0
        while i <= len(result) - len(sequence):
            if result[i:i+len(sequence)] == sequence:
                del result[i:i+len(sequence)]
            else:
                i += 1
    return result
