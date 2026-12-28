"""Explicit Windows/hidapi wired Thorn V2 application backup/recovery.

Target is fixed to 37B0:0040/0041, target byte zero. No receiver support.
The separate fw command remains a read-only/offline interface.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import struct
import time
from pathlib import Path
from types import SimpleNamespace

from superlamzu.targets import target as T
from superlamzu.updates.flash_protocol import (FlashError, packet, program_packet, normalize,
                             guard_transport, node_identity)

MRAM_BASE, MRAM_BYTES = 0x0E000000, 0x200000
OK = (0xA1, 0x02)
APP_VERSION = '0.0.1.16'


class FeatureReports:
    """Keep real transfer lengths: the reference backend pads short replies."""

    def __init__(self, node):
        import hid
        self.path = node.path
        self.raw = hid.device()
        self.raw.open_path(node.raw)

    def set_report(self, p):
        if len(p) != 64:
            raise ValueError("feature report must be 64 bytes")
        n = self.raw.send_feature_report(bytes((0,)) + p)
        if n != 65:
            raise FlashError(f"short HID send: {n}/65 bytes")

    def get_report(self):
        return bytes(self.raw.get_feature_report(0, 65))

    def close(self):
        self.raw.close()


class Device(FeatureReports):
    def __init__(self, node, *, allowed_pids=(T.APP_PID,T.BL_PID)):
        self.flash_identity = node_identity(node)
        if self.flash_identity[0] != T.VID or self.flash_identity[1] not in allowed_pids:
            raise FlashError('wrong device for the selected Thorn flashing route')
        super().__init__(node)


def require_serial(dev, serial):
    """Bind the open handle, not just the path returned before enumeration changed."""
    if not isinstance(serial, str) or not serial.strip():
        raise FlashError('missing USB serial for this job')
    try:
        actual = dev.raw.get_serial_number_string()
    except (OSError, RuntimeError, ValueError) as exc:
        raise FlashError('unable to verify opened USB serial') from exc
    if actual != serial:
        raise FlashError('opened USB serial differs from this job')


class Link:
    PIDS = (T.APP_PID,T.BL_PID)
    BOOT_PID = T.BL_PID
    BOOT_VERSION = 'b0.00.05.01'

    def __init__(self, dev, delay=0.003):
        guard_transport(dev,T.VID,self.PIDS)
        self.dev, self.delay = dev, delay
        self.last_reply = None
        self.app_end = T.BASE + T.SPAN

    def _program_range(self, address, size):
        end = min(self.app_end, T.APP_EXTENSION[1])
        if not 1 <= size <= 32 or address & 31 or not T.BASE <= address or address + size > end:
            raise ValueError('program outside selected target APP span')

    def request(self, p, *, timeout=2.0, address=False):
        guard_transport(self.dev,T.VID,(self.BOOT_PID,))
        if len(p) != 64 or p[4] != 0xB0 or p[5] not in (2,0x80,0x83):
            raise FlashError('unsupported direct-APP command; no erase or staged commit allowed')
        self._validate_command(p)
        required_length = p[6]+5 if p[5] == 2 else (32 if p[5] == 0x83 else 6)
        if p[3] != required_length:
            raise FlashError('inconsistent direct-APP command length')
        address = address or p[5] in (2,0x83)
        deadline = time.monotonic() + timeout
        last = None
        # A stale ACK is not success. Reads/programs are idempotent, but no erase
        # is exposed here and reboot packets use a separate one-shot method.
        for _ in range(3):
            self.dev.set_report(p)
            time.sleep(self.delay)
            for _poll in range(30):
                if time.monotonic() >= deadline:
                    break
                n = normalize(self.dev.get_report())
                last = n
                matches = n[2] == p[2] and n[4:6] == p[4:6]
                if address:
                    matches = matches and n[6:11] == p[6:11]
                if matches and n[0] in OK:
                    self.last_reply = n
                    return n
                if matches and n[0] >= 0xA2:
                    raise FlashError(f"command {p[5]:02X} rejected: {n.hex()}")
                # Poll briefly before resending; never accept another command's ACK.
                time.sleep(self.delay)
                if n[0] >= 0xA1:
                    break
        raise FlashError(f"no matching ACK for {p.hex()}; last={last.hex() if last else None}")

    def _validate_command(self, p):
        if p[2] != 0:
            raise FlashError('wrong Thorn mouse target byte')
        if p[5] == 2:
            self._program_range(int.from_bytes(p[7:11], 'big'), p[6])
        elif p[5] == 0x83:
            a = int.from_bytes(p[7:11],'big')
            if p[6] != 32 or not MRAM_BASE<=a<=MRAM_BASE+MRAM_BYTES-32:
                raise ValueError('read outside 2 MiB MRAM mapping')

    def version(self):
        n = self.request(packet(6, 0x80))
        version = ".".join(f"{v:02x}" for v in n[8:12])
        if version != self.BOOT_VERSION:
            raise FlashError(f'unexpected direct-APP bootloader: {version}')
        return version

    def read32(self, address):
        if not MRAM_BASE <= address <= MRAM_BASE + MRAM_BYTES - 32:
            raise ValueError("read outside 2 MiB MRAM mapping")
        p = packet(32, 0x83, bytes((32,)) + address.to_bytes(4, "big"))
        n = self.request(p, address=True)
        return bytes(v ^ 0x55 for v in n[11:43])

    def program32(self, address, data):
        # This API intentionally cannot write the bootloader or settings.
        self._program_range(address, len(data))
        self.request(program_packet(address, data), address=True)

    def reset(self, enter=False):
        guard_transport(self.dev,T.VID,(T.APP_PID if enter else self.BOOT_PID,))
        p = packet(1, 0 if enter else 4, b"\xb0", cls=0 if enter else 0xB0)
        try:
            self.dev.set_report(p)
        except (OSError, FlashError):
            # USB reset may abort SET_FEATURE. Re-enumeration is the evidence.
            pass


def nodes(pid):
    from superlamzu.host import cfg
    return cfg.hid.find_nodes(T.VID, pid)


def open_link(pid):
    if pid not in (T.APP_PID,T.BL_PID):
        raise FlashError('unsupported Thorn mouse PID; no USB access')
    if pid == T.APP_PID:
        # The ordinary mouse interface can appear before the config collection.
        identity = app_identity(allow_absent=True)
        return Link(_app_device(identity)) if identity else None
    from superlamzu.host import cfg
    found = nodes(pid)
    if not found:
        return None
    if len(found) != 1:
        raise FlashError("expected exactly one wired LAMZU bootloader interface")
    node = cfg.hid.pick_config_node(found)
    print(f"open {T.VID:04X}:{pid:04X}: {node.path}", flush=True)
    return Link(Device(node))


def wait_link(pid, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        link = open_link(pid)
        if link:
            return link
        time.sleep(0.25)
    raise FlashError(f"device did not enumerate as {T.VID:04X}:{pid:04X}")


def _app_device(identity):
    raw = identity['path']
    return Device(SimpleNamespace(raw=raw, path=raw.decode(), vid=T.VID, pid=T.APP_PID),
                  allowed_pids=(T.APP_PID,))


def open_app(serial):
    identity = app_identity()
    if identity.get('serial_number') != serial:
        raise FlashError('enumerated APP serial differs from this job')
    dev = _app_device(identity)
    try:
        require_serial(dev, serial)
    except BaseException:
        dev.close()
        raise
    return dev


def app_version(link, core=0):
    from superlamzu.host import cfg
    try:
        # GetFW is shared by both cores. Correlate the reply before reading it.
        reply = link._exchange(cfg.native.pkt(core, 16, 0, 0x81))
    except cfg.CfgError as exc:
        raise FlashError(f'APP version query failed: {exc}') from exc
    if not 4 <= reply[3] <= min(58, len(reply) - 6):
        raise FlashError('truncated APP version reply')
    return '.'.join(map(str, reply[6:10]))


def job_identity(job):
    path = Path(job) / 'native-before.json'
    if not path.is_file():
        raise FlashError('missing original APP identity for this job')
    before = json.loads(path.read_text('utf-8'))
    if (not isinstance(before, dict) or before.get('vid') != T.VID or before.get('pid') != T.APP_PID
            or not isinstance(before.get('serial'), str) or not before['serial'].strip()):
        raise FlashError('invalid original APP identity for this job')
    return before


def bootloader(job, *, recovery=False):
    from superlamzu.host import cfg
    serial = job_identity(job)['serial']
    link = open_link(T.BL_PID)
    if link is None:
        if recovery:
            check_identity(job, settings=False)
        dev = open_app(serial)
        try:
            version = app_version(cfg.Link(dev))
            print(f"APP version: {version}", flush=True)
            if version != APP_VERSION:
                raise FlashError("refusing bootloader entry for a different APP version")
            Link(dev).reset(enter=True)
        finally:
            dev.close()
        link = wait_link(T.BL_PID)
    try:
        require_serial(link.dev, serial)
    except BaseException:
        link.dev.close()
        raise
    link.serial = serial
    return link


def leave(link):
    try:
        link.reset()
    finally:
        link.dev.close()
    app = wait_link(T.APP_PID)
    from superlamzu.host import cfg
    try:
        if hasattr(link, 'serial'):
            require_serial(app.dev, link.serial)
        version = app_version(cfg.Link(app.dev))
        if version != APP_VERSION:
            raise FlashError(f'unexpected returned APP version: {version}')
        print(f"APP returned: {version}", flush=True)
        return version
    finally:
        app.dev.close()


def _return_app(job, link, *, installed=None):
    # A verified restore remains verified even if the APP cannot be reached.
    try:
        version = leave(link)
    except (OSError, FlashError) as exc:
        failure = dict(app_returned=False, app_return_error=str(exc))
        if installed:
            failure.update(phase=f'{installed}-app-not-enumerated',
                           recovery='Keep the wired mouse connected; use the saved previous-APP recovery when APP/BL is available.')
        save_state(job, **failure)
        raise
    success = dict(app_returned=True, app_return_error=None)
    if installed:
        success.update(phase=f'{installed}-running', app_version=version)
    save_state(job, **success)


def app_identity(*, allow_absent=False):
    import hid
    identities = [d for d in hid.enumerate(T.VID, T.APP_PID)
                  if d.get("interface_number") == 2 and d.get("usage_page") == 0xFFFF
                  and d.get("usage") == 0]
    if allow_absent and not identities:
        return None
    if len(identities) != 1:
        raise FlashError("expected exactly one wired Thorn V2 config interface")
    return identities[0]


def snapshot_app():
    """Read all exposed native profile values without selecting/changing profiles."""
    from superlamzu.host import cfg
    identity = app_identity()
    dev = open_app(identity.get('serial_number'))
    try:
        l = cfg.Link(dev)
        m = cfg.Mouse(l, 0)
        result = dict(vid=T.VID, pid=T.APP_PID, serial=identity["serial_number"],
                      firmware=app_version(l), active_profile=m.active_profile(),
                      sensor_backend=m.sensor_model(), profiles={})
        for profile in range(1, 4):
            p = cfg.Mouse(l, 0, profile)
            result["profiles"][str(profile)] = dict(
                stages=p.stages(), active_stage=p.active_stage(), polling=p.polling(),
                lod_raw=p.lod_raw(), angle_tune=p.angle_tune(),
                sleep_seconds=p.sleep_seconds(), panel_debounce=p.debounce(),
                speed_click=p.speed_click(), flags={k:p.flag(k) for k in cfg.native.BOOLS})
        return result
    finally:
        dev.close()


def load_backup(job):
    job = Path(job)
    data = (job / "app-before.bin").read_bytes()
    state_path = job / 'flash-state.json'
    state = json.loads(state_path.read_text('utf-8')) if state_path.exists() else {}
    validate_saved_app(data, state)
    compare_stock(data[:T.SPAN])
    load_advanced_backup(job)
    return data


def candidate_image(path, profile="FULL", *, builder=None):
    from superlamzu.builds.common import Image
    if profile not in ('FULL','SUPER'):
        raise FlashError("only the exact FULL or SUPER build is supported")
    candidate = Image(Path(path))
    # Source and output agreement, not just a stale manifest's PASS string.
    if builder is None:
        from superlamzu.builds.patch import build
        builder = build(profile)
    if candidate.mem != builder.output_mem() or candidate.entry != builder.image.entry:
        raise FlashError(f"only the exact source-built {profile} candidate is accepted")
    return candidate


def app_span(size, base, stock_span, extension):
    if type(size) is int and (size == stock_span or (extension and extension[0] < base + size <= extension[1])):
        return size
    raise FlashError('incorrect application span')


def mouse_span(size):
    return app_span(size, T.BASE, T.SPAN, T.APP_EXTENSION)


def validate_saved_app(data, state):
    span = mouse_span(len(data))
    if span != state.get('app_span_bytes', T.SPAN) or struct.unpack_from('<II', data) != (T.SP, T.RESET):
        raise FlashError('invalid saved application span/vectors')
    return span


def overlay_app(baseline, base, memory):
    if memory and not (base <= min(memory) <= max(memory) < base + len(baseline)):
        raise FlashError('candidate requires a complete actual APP baseline')
    data = bytearray(baseline)
    for address, value in memory.items():
        data[address-base] = value
    return bytes(data)


def _standard_mouse(candidate):
    from superlamzu.updates.ota_image import standard_slot
    return standard_slot('THORN_V2', T.BASE, T.BASE + T.SPAN, candidate.mem)


def candidate_bytes(path, before, profile="FULL"):
    candidate = candidate_image(path, profile)
    mouse_span(len(before))
    if profile == 'SUPER':
        return _standard_mouse(candidate)
    return overlay_app(before, T.BASE, candidate.mem)


def capture_app_span(current, before, stock, base, extension, *, standard=False):
    """Bind this operation's recovery bytes to the current install window."""
    if len(stock) != len(before) or (len(current) < len(before) and
            not (standard and extension and extension[0] < base + len(current) <= extension[1])):
        raise FlashError('incomplete application baseline')
    overlap = min(len(current), len(before))
    assert_bytes(current[:overlap], before[:overlap], 'baseline APP')
    if len(current) > len(before):
        if not extension or base + len(current) > extension[1]:
            raise FlashError('target has no APP extension')
        start = max(len(before), extension[0]-base)
        if not standard and any(value != 0xff for value in current[start:]):
            raise FlashError('new APP extension overlaps occupied device bytes')
    return current, stock[:overlap] + current[overlap:]


def app_chunks(base, stock_span, before, after, hook):
    if len(before) != len(after):
        raise ValueError("mismatched application spans")
    chunks = [(base+off, after[off:off+32]) for off in range(0, len(before), 32)
              if before[off:off+32] != after[off:off+32]]
    # Program the tail before any original site can branch there.
    if hook is not None:
        hook &= ~31
    tail = (base + stock_span) & ~31
    chunks.sort(key=lambda item: 2 if item[0] == hook else 0 if item[0] >= tail else 1)
    return chunks


def changed_chunks(before, after):
    mouse_span(len(before))
    return app_chunks(T.BASE, T.SPAN, before, after, T.GROUP1)


def assert_bytes(got, expected, label):
    if got != expected:
        at = next((i for i, (a, b) in enumerate(zip(got, expected)) if a != b), min(len(got), len(expected)))
        raise FlashError(f"{label} differs at +{at:#x} ({len(got)}/{len(expected)} bytes)")


def program_checked(link, chunks, job, label, *, attempted=None):
    for i, (address, data) in enumerate(chunks, 1):
        # Log intent before sending: recovery includes a packet whose ACK was lost.
        with (Path(job) / "program.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(dict(operation=label, address=hex(address), bytes=len(data))) + "\n")
            f.flush()
            os.fsync(f.fileno())
        if attempted is not None:
            attempted.append((address, data))
        link.program32(address, data)
        # The last short write still uses a 32-byte read, ending at the last written byte.
        start = max(T.BASE, address + len(data) - 32)
        actual = link.read32(start)[address-start:address-start+len(data)]
        assert_bytes(actual, data, f"{label} readback {address:#x}")
        if i % 16 == 0 or i == len(chunks):
            print(f"{label}: {i}/{len(chunks)} blocks verified", flush=True)


def restore(job):
    """Recover exact APP and, for new jobs, its saved 16-byte extension record."""
    job = Path(job).resolve()
    before = load_backup(job)
    restore_advanced_via_app(job)
    link = bootloader(job, recovery=True)
    try:
        print(f"Bootloader: {link.version()}", flush=True)
        link.app_end = T.BASE + len(before)
        current = read_range(link, T.BASE, len(before), "Recovery pre-read")
        program_checked(link, changed_chunks(current, before), job, "restore")
        assert_bytes(read_range(link, T.BASE, len(before), "Recovery verify"), before, "stock APP")
        save_state(job, phase="stock-restored", recovery_verified_bytes=len(before), erase_sent=False, app_returned=False)
    except BaseException as exc:
        save_state(job, phase="recovery-failed-stay-in-bl", error=str(exc), app_returned=False)
        link.dev.close()
        raise
    _return_app(job, link)


def check_identity(job, *, settings=True):
    before = job_identity(job)
    now = snapshot_app()
    if settings and json.loads(json.dumps(now)) != before:
        raise FlashError("native device identity/config differs from this job's snapshot")
    keys = ("vid", "pid", "serial", "firmware", "sensor_backend")
    if any(now[k] != before.get(k) for k in keys):
        raise FlashError("connected APP identity differs from this backup's device")
    return now


def probe_write(job):
    """Reversible B immediate change, then restore, without the ambiguous erase."""
    job = Path(job).resolve()
    before = load_backup(job)
    span = len(before)
    check_identity(job)
    link = bootloader(job)
    restored = False
    address = 0x0E087000
    original = before[address-T.BASE:address-T.BASE+32]
    modified = bytearray(original)
    modified[0x14] = 0x44
    writes_started = False
    try:
        if original[0x14] != 4:
            raise FlashError("write-probe preimage is not the proven 05:44 B immediate")
        print(f"Bootloader: {link.version()}", flush=True)
        assert_bytes(read_range(link, T.BASE, span, "Pre-write verify"), before, "stock APP")
        save_state(job, phase="write-probe-started", probe_address=hex(address), erase_sent=False)
        writes_started = True
        program_checked(link, [(address, bytes(modified))], job, "probe-B")
        program_checked(link, [(address, original)], job, "probe-restore")
        assert_bytes(read_range(link, T.BASE, span, "Probe restoration verify"), before, "stock APP")
        restored = True
        save_state(job, phase="erase-free-write-proven", probe_restored=True, erase_sent=False)
    except BaseException as exc:
        save_state(job, phase="probe-failed", error=str(exc), erase_sent=False)
        # Best-effort stock rollback is itself read back before restarting.
        if writes_started:
            try:
                program_checked(link, [(address, original)], job, "probe-rollback")
                assert_bytes(read_range(link, T.BASE, span, "Rollback verify"), before, "stock APP")
                restored = True
                save_state(job, phase="probe-failed-stock-restored", probe_restored=True)
            except BaseException as rollback:
                save_state(job, phase="probe-failed-stay-in-bl", rollback_error=str(rollback), app_returned=False)
        else:
            restored = True  # Nothing was modified; normal APP can safely resume.
        raise
    finally:
        if restored:
            _return_app(job, link)
        else:
            link.dev.close()


def apply_image(job, image, before, wanted, label, *, save_current=False, stock=None):
    """Common tested transfer path; rollback is always to this operation's baseline."""
    job = Path(job)
    expected_path = job / f"app-{label}-expected.bin"
    standard = stock is not None and label in ('SUPER', 'SUPER-SNAPSHOT')
    if standard:
        wanted = _standard_mouse(wanted)
        span = mouse_span(len(wanted))
    else:
        span = mouse_span(max(len(before), wanted.end-T.BASE) if stock is not None else len(before))
    link = bootloader(job)
    attempted = []
    try:
        print(f"Bootloader: {link.version()}", flush=True)
        current = read_range(link, T.BASE, span, "Final baseline pre-read")
        if stock is not None:
            before, stock = capture_app_span(current, before, stock, T.BASE, T.APP_EXTENSION,
                                             standard=standard)
            if not standard:
                tail = T.APP_EXTENSION[0] - T.BASE
                wanted = overlay_app(before[:tail] + stock[tail:], T.BASE, wanted.mem)
            save_bytes(job / "app-stock.bin", stock)
            if save_current:
                save_bytes(job / "app-baseline-reference.bin", before)
                save_state(job, baseline_verified_bytes=span)
        else:
            assert_bytes(current, before, "baseline APP")
        if stock is not None or save_current:
            save_bytes(job / "app-before.bin", current)
        if expected_path.exists():
            assert_bytes(expected_path.read_bytes(), wanted, f"saved {label} plan")
        else:
            save_bytes(expected_path, wanted)
        chunks = changed_chunks(before, wanted)
        modified = sum(a != b for a, b in zip(before, wanted))
        print(f"{label}: {modified} changed bytes, {len(chunks)} blocks; no erase", flush=True)
        save_state(job, phase=f"programming-{label}", candidate=str(Path(image).resolve()),
                   changed_blocks=len(chunks), changed_bytes=modified, app_span_bytes=span, erase_sent=False)
        link.app_end = T.BASE + span
        program_checked(link, chunks, job, label, attempted=attempted)
        actual = read_range(link, T.BASE, span, f"Full {label} verify")
        assert_bytes(actual, wanted, f"full {label} APP")
        save_bytes(job / f"app-{label}-readback.bin", actual)
        save_state(job, phase=f"{label}-verified", verified_bytes=len(actual), erase_sent=False)
    except BaseException as exc:
        save_state(job, phase="flash-failed", error=str(exc))
        if not attempted:
            _return_app(job, link)
            save_state(job, phase='pre-write-failed-baseline-running', app_unchanged=True)
            raise
        try:
            rollback = [(a, before[a-T.BASE:a-T.BASE+len(d)]) for a,d in reversed(attempted)]
            program_checked(link, rollback, job, "automatic-baseline-rollback")
            assert_bytes(read_range(link, T.BASE, span, "Rollback verify"), before, "baseline APP")
            save_state(job, phase="flash-failed-baseline-restored", recovery_verified_bytes=len(before))
        except BaseException as rollback_error:
            save_state(job, phase="flash-failed-stay-in-bl", rollback_error=str(rollback_error))
            link.dev.close()
        else:
            _return_app(job, link)
        raise
    _return_app(job, link, installed=label)
    return wanted


def full_baseline(previous_job):
    """Read the historical BDB backup; never rebuild a retired firmware variant."""
    previous_job = Path(previous_job).resolve()
    stock = load_backup(previous_job)
    state = json.loads((previous_job / "flash-state.json").read_text("utf-8"))
    if not state.get("probe_restored") or state.get("bootloader") != "b0.00.05.01":
        raise FlashError("previous job does not contain the verified erase-free device path")
    before = (previous_job / "app-BDB-readback.bin").read_bytes()
    assert_bytes(before, (previous_job / "app-BDB-expected.bin").read_bytes(),
                 "previous verified BDB readback/plan")
    if len(before) != T.SPAN or struct.unpack_from("<II", before) != (T.SP, T.RESET):
        raise FlashError("invalid historical BDB application span/vectors")
    return stock, before


def restore_previous(job):
    """Return FULL to the actual BDB application captured before that upgrade."""
    job = Path(job).resolve()
    before = load_previous_backup(job)
    link = bootloader(job, recovery=True)
    try:
        print(f"Bootloader: {link.version()}", flush=True)
        current = read_range(link, T.BASE, T.SPAN, "BDB recovery pre-read")
        program_checked(link, changed_chunks(current, before), job, "restore-BDB")
        assert_bytes(read_range(link, T.BASE, T.SPAN, "BDB recovery verify"), before, "BDB APP")
        save_state(job, phase="BDB-restored", recovery_verified_bytes=len(before), erase_sent=False, app_returned=False)
    except BaseException as exc:
        save_state(job, phase="recovery-failed-stay-in-bl", error=str(exc), app_returned=False)
        link.dev.close()
        raise
    _return_app(job, link)


def load_previous_backup(job):
    """Validate the historical dependency using saved bytes, also after a move."""
    job = Path(job).resolve()
    stock = (job / "app-stock.bin").read_bytes()
    compare_stock(stock)
    before = (job / "app-before.bin").read_bytes()
    state = json.loads((job / "flash-state.json").read_text("utf-8"))
    saved = state.get("previous_job")
    if not isinstance(saved, str) or not saved:
        raise FlashError("historical recovery job has no previous_job reference")
    original = Path(saved)
    colocated = job.parent / original.name
    # Prefer the moved tree's own dependency even if an older copy remains at
    # the recorded path. Saved byte comparisons still establish its identity.
    previous = colocated if colocated.is_dir() else original
    reference_stock, reference = full_baseline(previous)
    assert_bytes(stock, reference_stock, "saved stock baseline")
    assert_bytes(before, reference, "saved BDB baseline")
    return before


def verified_full_baseline(previous_job):
    """Use a saved, completely verified FULL/SUPER image, not rebuilt source.

    This keeps an older 35-preset FULL backup valid after the table grows.
    """
    previous_job = Path(previous_job).resolve()
    state = json.loads((previous_job / "flash-state.json").read_text("utf-8"))
    label = state.get("artifact_label", "FULL")
    if (label not in ("FULL", "FULL-CAL16", "FULL-CUSTOM", "FULL-SNAPSHOT", "SUPER", "SUPER-SNAPSHOT") or not state.get("probe_restored")
            or state.get("bootloader") != "b0.00.05.01"
            or state.get("erase_sent") is not False
            or state.get("phase") not in (f"{label}-running", f"{label}-accepted-host")):
        raise FlashError("previous job is not a completely verified, running FULL baseline")
    stock = (previous_job / "app-stock.bin").read_bytes()
    span = validate_saved_app(stock, state)
    compare_stock(stock[:T.SPAN])
    before = (previous_job / f"app-{label}-readback.bin").read_bytes()
    assert_bytes(before, (previous_job / f"app-{label}-expected.bin").read_bytes(),
                 "previous FULL readback/plan")
    if validate_saved_app(before, state) != span or state.get('verified_bytes') != span:
        raise FlashError("invalid previous FULL application span/vectors")
    return stock, before


def write_recovery_script(job, filename, command):
    if command not in ("restore", "restore-previous", "restore-update", "restore-receiver"):
        raise ValueError("unsupported recovery command")
    try:
        relative_root = os.path.relpath(T.ROOT, Path(job).resolve()).replace("'", "''")
        project = f"[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '{relative_root}'))"
    except ValueError:
        # Windows cannot express a relative path across drives. External backup
        # directories retain their original supported absolute project link.
        project = "'" + str(T.ROOT).replace("'", "''") + "'"
    script = ("param([switch]$CheckOnly)\n"
              "$ErrorActionPreference = 'Stop'\n"
              f"$Project = {project}\n"
              f"& (Join-Path $Project 'tools/Restore-App.ps1') -Command {command} "
              "-Job $PSScriptRoot -CheckOnly:$CheckOnly\n"
              "exit $LASTEXITCODE\n")
    save_bytes(Path(job) / filename, script.encode("utf-8"))


def flash_update(job, image, previous_job, preset=None, custom=None, profile='FULL'):
    """FULL/SUPER upgrade using immutable prior bytes and erase-free transfer."""
    from superlamzu.host import cfg
    from superlamzu.config import protocol as P
    from superlamzu.sensors.fps import SUPPORTED_PRESET_COUNTS
    from superlamzu.sensors.frame_timing import recipe
    from superlamzu.builds.patch import build
    from superlamzu.builds.profiles import TELEMETRY_FLAGS
    builder = build(profile)
    expected_flags = builder.extension['flags']
    expected_count = builder.advanced['preset_count']
    # Source capabilities are independent of the features in this build.
    public_super_v030 = 0x1EB5
    current_full_flags = expected_flags | P.F_B | TELEMETRY_FLAGS
    variant_flags = (public_super_v030, public_super_v030 | P.F_B,
                     65471, 65471 & ~TELEMETRY_FLAGS, 57279, 8119,
                     current_full_flags, current_full_flags & ~TELEMETRY_FLAGS)
    if custom is not None:
        custom = recipe(custom)
        preset = P.CUSTOM_FPS_ID
    elif preset is None and profile == 'FULL' and expected_count > 35:
        preset = 35
    elif preset is not None and (type(preset) is not int or not 0 <= preset < expected_count):
        raise FlashError("select stock or an explicit custom timing recipe for this build")
    job, previous_job = Path(job).resolve(), Path(previous_job).resolve()
    stock, before = verified_full_baseline(previous_job)
    candidate = candidate_image(image, profile, builder=builder)
    # No receiver bootloader entry, discovery or writes: these are wired-only.
    snapshot = check_identity(previous_job, settings=False)
    dev = open_app(snapshot['serial'])
    try:
        link = cfg.Link(dev)
        mouse = cfg.Mouse(link, 0)
        caps = mouse.capabilities()
        if (caps["flags"] not in (31, 159, 415, 959, 1983, 4031, 8127, 16319, 32703,
                                 expected_flags, *variant_flags)
                or caps["preset_count"] not in (1, *SUPPORTED_PRESET_COUNTS)):
            raise FlashError("update requires a verified FULL or SUPER application")
        extension = dict(capabilities=caps, fps=mouse.fps_status(), lock=mouse.lock_status(),
                          counting_enabled=mouse.stats()["counting_enabled"] if caps['flags'] & P.F_STATS else False,
                         custom=mouse.fps_custom_status() if caps["flags"] & P.F_FPS_CUSTOM else None,
                         debounce={str(p): cfg.Mouse(link, 0, p).debounce_values() for p in range(1, 4)})
    finally:
        dev.close()
    job.mkdir(parents=True, exist_ok=False)
    save_bytes(job / "native-before.json", (json.dumps(snapshot, indent=2) + "\n").encode())
    save_bytes(job / "extension-before.json", (json.dumps(extension, indent=2) + "\n").encode())
    label = f"{profile}-SNAPSHOT"
    save_state(job, phase=f"{label}-prepared", artifact_label=label,
               previous_job=str(previous_job), baseline="verified-FULL",
               bootloader="b0.00.05.01", probe_restored=True,
               backup_scope="application-span-only", full_mram_backup=False, erase_sent=False,firmware_profile=profile)
    write_recovery_script(job, "Restore-Previous-FULL.ps1", "restore-update")
    wanted = apply_image(job, image, before, candidate, label, save_current=True, stock=stock)
    # Verify the installed capabilities; preserve the firmware's startup settings
    # unless an explicit timing selection was requested.
    try:
        capture_advanced_via_app(job, wanted)
        now = snapshot_app()
        if json.loads(json.dumps(now)) != json.loads(json.dumps(snapshot)):
            raise FlashError("native profile settings changed across the update")
        dev = open_app(snapshot['serial'])
        try:
            link = cfg.Link(dev)
            mouse = cfg.Mouse(link, 0)
            caps = mouse.capabilities()
            if caps["flags"] != expected_flags or caps["preset_count"] != expected_count:
                raise FlashError(f"new {profile} capabilities were not reported")
            db = {str(p): cfg.Mouse(link, 0, p).debounce_values() for p in range(1, 4)}
            if json.loads(json.dumps(db)) != json.loads(json.dumps(extension["debounce"])):
                raise FlashError("native debounce values changed across the update")
            if custom is not None:
                mouse.fps_custom_set(custom)
            elif preset is not None:
                mouse.fps_set(preset)
            deadline = time.monotonic() + 5
            fps = mouse.fps_status()
            while preset is not None and fps["pending"] and time.monotonic() < deadline:
                time.sleep(.12)
                fps = mouse.fps_status()
            if preset is not None and (
                    fps["requested"], fps["applied"], fps["pending"]) != (preset, preset, False):
                raise FlashError(f"selected frame timing did not finish applying: {fps}")
            readback = mouse.fps_custom_status() if custom is not None else None
            if custom is not None and (not readback["readback_valid"] or not readback["readback_matches"]
                                       or readback["readback"] != custom):
                raise FlashError("custom timing SPI readback does not match")
            if profile == 'FULL':
                old_lock = extension["lock"]
                mouse.set_lock(old_lock["enabled"], old_lock["lead_us"])
            lock = mouse.lock_status()
            if profile == 'FULL' and lock != old_lock:
                raise FlashError("LOCK state did not read back as requested")
            if extension["counting_enabled"] and caps['flags'] & P.F_STATS:
                mouse.stats_switch(True)
            health = dict(capabilities=caps, fps=fps, custom=readback, lock=lock, debounce=db,
                          native_settings_unchanged=True,
                          scope_fps_measurement="awaiting user oscilloscope reading")
        finally:
            dev.close()
        save_bytes(job / "native-after.json", (json.dumps(now, indent=2) + "\n").encode())
        save_bytes(job / "app-health-after.json", (json.dumps(health, indent=2) + "\n").encode())
        save_state(job, phase=f"{label}-accepted-host", health=health)
        print(f"Frame timing requested={fps['requested']}, applied={fps['applied']}, "
              f"pending={int(fps['pending'])}; "
              "physical FPS awaits scope measurement.", flush=True)
    except BaseException as exc:
        save_state(job, phase=f"{label}-host-check-failed", host_check_error=str(exc))
        raise


def load_update_backup(job):
    job = Path(job)
    state = json.loads((job / "flash-state.json").read_text("utf-8"))
    if state.get("baseline") != "verified-FULL":
        raise FlashError("job has no verified previous FULL baseline")
    before = (job / "app-baseline-reference.bin").read_bytes()
    if validate_saved_app(before, state) != state.get("baseline_verified_bytes"):
        raise FlashError("job has no complete verified APP baseline")
    if (job / "app-before.bin").exists():
        assert_bytes((job / "app-before.bin").read_bytes(), before, "saved actual FULL baseline")
    load_advanced_backup(job)
    return before


def load_advanced_backup(job):
    """Optional for historical APP-only jobs; required once the manifest declares it."""
    job = Path(job)
    state_path = job / 'flash-state.json'
    state = json.loads(state_path.read_text('utf-8')) if state_path.exists() else {}
    item = state.get('advanced_backup')
    if item is None:
        return None
    if item != dict(address=T.ADV_STORAGE, bytes=16, file='advanced-before.bin', source='actual-device-bytes'):
        raise FlashError('advanced recovery metadata is not the exact target record')
    data = (job / 'advanced-before.bin').read_bytes()
    if len(data) != 16:
        raise FlashError('advanced recovery record must contain exactly 16 saved bytes')
    recovery = (job / 'app-settings-recovery.bin').read_bytes()
    validate_saved_app(recovery, state)
    return data


def capture_advanced_via_app(job, recovery_image):
    """FULL install itself never writes NVM. Back up before enabling user saves.

    The target bootloader rejects reads outside APP; use the versioned FULL
    fixed-record GET instead. Keep this exact runnable APP for recovery without
    depending on the current source or build directory.
    """
    from superlamzu.host import cfg
    from superlamzu.config import protocol as P
    job = Path(job)
    identity = check_identity(job, settings=False)
    dev = open_app(identity['serial'])
    try:
        mouse = cfg.Mouse(cfg.Link(dev), 0)
        first = mouse._global_extension(P.SAVE_ADVANCED, reply_length=19)[3:]
        second = mouse._global_extension(P.SAVE_ADVANCED, reply_length=19)[3:]
        assert_bytes(second, first, 'advanced APP readback')
        if len(first) != 16:
            raise FlashError('advanced APP reply does not contain the complete record')
    finally:
        dev.close()
    save_bytes(job / 'advanced-before.bin', first)
    save_bytes(job / 'app-settings-recovery.bin', recovery_image)
    save_state(job, advanced_backup=dict(address=T.ADV_STORAGE, bytes=16,
               file='advanced-before.bin', source='actual-device-bytes'),
               advanced_recovery='fixed-record-app', advanced_capture='after-install-before-settings-writes')


def restore_advanced_via_app(job):
    """Recover only this fixed record, using saved APP bytes if APP is unavailable."""
    from superlamzu.host import cfg
    from superlamzu.config import protocol as P
    job = Path(job)
    data = load_advanced_backup(job)
    if data is None:
        return
    recovery = (job / 'app-settings-recovery.bin').read_bytes()
    def perform():
        identity = check_identity(job, settings=False)
        dev = open_app(identity['serial'])
        try:
            mouse = cfg.Mouse(cfg.Link(dev), 0)
            current = mouse._global_extension(P.SAVE_ADVANCED, reply_length=19)[3:]
            if current != data:
                mouse._global_extension(P.SAVE_ADVANCED, (2, *data), write=True, reply_length=19)
            actual = mouse._global_extension(P.SAVE_ADVANCED, reply_length=19)[3:]
            assert_bytes(actual, data, 'actual saved advanced record')
        finally:
            dev.close()
    try:
        perform()
    except (cfg.CfgError, cfg.hid.HidOpenError, OSError, FlashError) as exc:
        # Recoverability is independent of a damaged application's settings ABI.
        # If APP still enumerates, never replace a different device's firmware.
        link = bootloader(job, recovery=True)
        try:
            link.version()
            link.app_end = T.BASE + len(recovery)
            current = read_range(link,T.BASE,len(recovery),'Settings recovery APP pre-read')
            program_checked(link,changed_chunks(current,recovery),job,'settings-recovery-APP')
            assert_bytes(read_range(link,T.BASE,len(recovery),'Settings recovery APP verify'),recovery,'saved settings recovery APP')
        except BaseException:
            link.dev.close()
            raise
        _return_app(job, link)
        perform()
    save_state(job, advanced_record_restored=True)


def flash_install(job, image, stock_job, profile='FULL'):
    """First FULL/SUPER install from this mouse's stock; start at stock FPS."""
    from superlamzu.host import cfg
    from superlamzu.builds.patch import build
    stock_job, job = Path(stock_job).resolve(), Path(job).resolve()
    before = load_backup(stock_job)
    state = json.loads((stock_job / "flash-state.json").read_text("utf-8"))
    if (state.get("bootloader") != "b0.00.05.01"
            or state.get("probe_restored") is not True
            or state.get("erase_sent") is not False):
        raise FlashError("first install requires this mouse's restored erase-free stock probe")
    builder = build(profile)
    candidate = candidate_image(image, profile, builder=builder)
    snapshot = check_identity(stock_job)
    if snapshot["firmware"] != "0.0.1.16" or snapshot["sensor_backend"] != 4:
        raise FlashError("first install requires the exact Thorn V2 sensor/firmware target")
    job.mkdir(parents=True, exist_ok=False)
    save_bytes(job / "native-before.json", (json.dumps(snapshot, indent=2) + "\n").encode())
    # Self-contained stock recovery: never depends on build/ or another device.
    save_state(job, phase=f"{profile}-prepared", artifact_label=profile,firmware_profile=profile,
               stock_job=str(stock_job), bootloader="b0.00.05.01",
               probe_restored=True, erase_sent=False,
               backup_scope="application-span-only", full_mram_backup=False)
    write_recovery_script(job, "Restore-Stock.ps1", "restore")
    wanted = apply_image(job, image, before, candidate, profile, stock=before)
    try:
        capture_advanced_via_app(job, wanted)
        now = snapshot_app()
        if json.loads(json.dumps(now)) != json.loads(json.dumps(snapshot)):
            raise FlashError("native profile settings changed across first install")
        dev = open_app(snapshot['serial'])
        try:
            link = cfg.Link(dev)
            mouse = cfg.Mouse(link, 0)
            caps = mouse.capabilities()
            if (caps["flags"] != builder.extension["flags"]
                    or caps["preset_count"] != builder.advanced["preset_count"]):
                raise FlashError(f"installed {profile} capability/table does not match this build")
            fps, lock = mouse.fps_status(), mouse.lock_status()
            if (fps["requested"], fps["applied"], fps["pending"]) != (0, 0, False):
                raise FlashError("first install did not start at stock FPS")
            if lock["enabled"]:
                raise FlashError("first install unexpectedly enabled LOCK")
            debounce = {str(p): cfg.Mouse(link, 0, p).debounce_values() for p in range(1, 4)}
            health = dict(capabilities=caps, fps=fps, lock=lock,
                          debounce=debounce, native_settings_unchanged=True,
                          physical_acceptance="awaiting user movement/buttons/wireless observation")
        finally:
            dev.close()
        save_bytes(job / "native-after.json", (json.dumps(now, indent=2) + "\n").encode())
        save_bytes(job / "app-health-after.json", (json.dumps(health, indent=2) + "\n").encode())
        save_state(job, phase=f"{profile}-accepted-host", health=health)
    except BaseException as exc:
        save_state(job, phase=f"{profile}-host-check-failed", host_check_error=str(exc))
        raise


def restore_update(job):
    """Restore the immutable previous FULL backup without rebuilding any code."""
    job = Path(job).resolve()
    before = load_update_backup(job)
    restore_advanced_via_app(job)
    link = bootloader(job, recovery=True)
    try:
        print(f"Bootloader: {link.version()}", flush=True)
        link.app_end = T.BASE + len(before)
        current = read_range(link, T.BASE, len(before), "Previous FULL recovery pre-read")
        program_checked(link, changed_chunks(current, before), job, "restore-previous-FULL")
        assert_bytes(read_range(link, T.BASE, len(before), "Previous FULL recovery verify"),
                     before, "previous FULL APP")
        save_state(job, phase="previous-FULL-restored", recovery_verified_bytes=len(before), erase_sent=False, app_returned=False)
    except BaseException as exc:
        save_state(job, phase="recovery-failed-stay-in-bl", error=str(exc), app_returned=False)
        link.dev.close()
        raise
    _return_app(job, link)


def read_range(link, base, size, label):
    if size <= 0 or not MRAM_BASE <= base < base + size <= MRAM_BASE + MRAM_BYTES:
        raise ValueError("invalid read range")
    out = bytearray()
    start = time.monotonic()
    last = min(max(base, base + size - 32), MRAM_BASE + MRAM_BYTES - 32)
    while len(out) < size:
        count = len(out)
        address = min(base + count, last)
        data = link.read32(address)
        data = data[base + count - address:]
        if len(data) < min(32, size-count):
            raise FlashError(f'{label}: short read at {address:#x}')
        out.extend(data[:size - count])
        if len(out) % 0x10000 == 0 or len(out) == size:
            print(f"{label}: {len(out)}/{size} ({time.monotonic()-start:.1f}s)", flush=True)
    return bytes(out)


def save_bytes(path, data):
    path = Path(path)
    if path.exists():
        raise FlashError(f"refusing to replace backup {path}")
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    if path.read_bytes() != data:
        raise FlashError(f"backup readback failed: {path}")


def save_state(job, **updates):
    path = Path(job) / "flash-state.json"
    state = json.loads(path.read_text("utf-8")) if path.exists() else {}
    state.update(updates)
    state["updated_at"] = datetime.datetime.now().astimezone().isoformat()
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    # Windows may briefly hold a just-written file open across a rename.
    for delay in (0.02, 0.08, None):
        try:
            temporary.replace(path)
            return
        except PermissionError as exc:
            if delay is None or getattr(exc, 'winerror', None) not in (5, 32, 33):
                raise
            time.sleep(delay)


def compare_stock(data):
    from superlamzu.builds.common import Image
    stock = Image(T.STOCK)
    if len(data) != T.SPAN:
        raise FlashError("APP backup has incorrect length")
    mismatches = [(a, v, data[a-T.BASE]) for a, v in stock.mem.items() if data[a-T.BASE] != v]
    if mismatches:
        raise FlashError(f"device differs from supplied stock at {len(mismatches)} defined bytes; first={mismatches[:8]}")
    sp, reset = struct.unpack_from("<II", data)
    if (sp, reset) != (T.SP, T.RESET):
        raise FlashError("unexpected device vectors")
    return {"defined_bytes_match": len(stock.mem), "span_bytes": len(data),
            "gap_bytes": len(data)-len(stock.mem),
            "gap_values": {hex(a): data[a-T.BASE] for a in range(T.BASE, T.BASE+T.SPAN) if a not in stock.mem}}


def backup(job):
    job = Path(job).resolve()
    job.mkdir(parents=True, exist_ok=True)
    if (job / "mram-before.bin").exists() or (job / "app-before.bin").exists():
        raise FlashError("use a fresh job directory; existing device backup is protected")
    if not (job / 'native-before.json').exists():
        save_bytes(job / 'native-before.json', (json.dumps(snapshot_app(), indent=2)+'\n').encode())
    check_identity(job)
    link = bootloader(job)
    try:
        version = link.version()
        print(f"Bootloader: {version}; raw={link.last_reply.hex()}", flush=True)
        first = link.read32(T.BASE)
        print(f"APP vector read: {first.hex()}; raw={link.last_reply.hex()}", flush=True)
        if struct.unpack_from("<II", first) != (T.SP, T.RESET):
            raise FlashError("bootloader read does not return expected APP vectors")
        if link.read32(T.BASE + 32) == first:
            raise FlashError("address-specific reads returned identical vector chunks")
        app = read_range(link, T.BASE, T.SPAN, "APP backup")
        save_bytes(job / "app-before.bin", app)
        match = compare_stock(app)
        # b0.00.05.01 rejected the MRAM-base probe (0E000000). Never bypass
        # that boundary, or describe this application image as a full-chip backup.
        save_state(job, phase="app-backup-complete", bootloader=version, stock_match=match,
                   target_vid=T.VID, app_pid=T.APP_PID, bl_pid=T.BL_PID,
                   backup_scope="application-span-only", full_mram_backup=False)
        print("APP backup saved; no erase/program command was sent.", flush=True)
    except BaseException as exc:
        save_state(job, phase="backup-failed", error=str(exc))
        raise
    finally:
        _return_app(job, link)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup", help="back up exact stock APP span and native settings snapshot; no writes")
    b.add_argument("--job", type=Path, required=True)
    sub.add_parser("exit", help="leave bootloader without modifying MRAM")
    for name in ("probe-write", "restore", "restore-previous", "restore-update"):
        q = sub.add_parser(name, help="explicit APP-only write; no erase or NVM access")
        q.add_argument("--job", type=Path, required=True)
        if name.startswith("restore"):
            q.add_argument("--check-only", action="store_true", help="validate saved recovery bytes only; no USB access or state writes")
    q = sub.add_parser("flash-update", help="verified FULL/SUPER upgrade with backup and previous-image rollback")
    q.add_argument("--job", type=Path, required=True)
    q.add_argument("--previous-job", type=Path, required=True)
    q.add_argument('--profile',choices=('FULL','SUPER'),default='FULL')
    q.add_argument("--image", type=Path)
    timing = q.add_mutually_exclusive_group()
    timing.add_argument("--preset", type=int, help="apply an explicit timing ID supported by the target; 0 is stock")
    timing.add_argument("--custom", type=int, nargs=3, metavar=("U", "SLOW", "FAST"),
                        help="apply an explicit custom timing recipe after update")
    q = sub.add_parser("flash-install", help="first FULL/SUPER install from this mouse's verified stock backup/probe")
    q.add_argument("--job", type=Path, required=True)
    q.add_argument("--stock-job", type=Path, required=True)
    q.add_argument('--profile',choices=('FULL','SUPER'),default='FULL')
    q.add_argument("--image", type=Path)
    a = p.parse_args(argv)
    if a.cmd in ('flash-update','flash-install') and a.image is None:
        if a.profile=='SUPER':
            from superlamzu.builds.releases import artifact_name,latest_dir
            a.image=latest_dir('THORN_V2')/artifact_name('THORN_V2','mouse')
        else:
            a.image=T.ROOT/f'build/LAMZU_{a.profile}_00.00.01.16.hex'
    try:
        if getattr(a, "check_only", False):
            loader = {"restore": load_backup, "restore-previous": load_previous_backup,
                      "restore-update": load_update_backup}[a.cmd]
            data = loader(a.job)
            print(f"Recovery check PASS: {a.cmd}; {len(data)} saved APP bytes; no USB access", flush=True)
        elif a.cmd == "backup":
            backup(a.job)
        elif a.cmd == "probe-write":
            probe_write(a.job)
        elif a.cmd == "restore":
            restore(a.job)
        elif a.cmd == "restore-previous":
            restore_previous(a.job)
        elif a.cmd == "flash-update":
            flash_update(a.job, a.image, a.previous_job, a.preset,
                         dict(zip(("unit", "slow", "fast"), a.custom)) if a.custom else None,profile=a.profile)
        elif a.cmd == "flash-install":
            flash_install(a.job, a.image, a.stock_job,profile=a.profile)
        elif a.cmd == "restore-update":
            restore_update(a.job)
        else:
            link = open_link(T.BL_PID)
            if not link:
                raise FlashError("no wired LAMZU bootloader found")
            leave(link)
    except (OSError, FlashError, ValueError) as exc:
        print(f"error: {exc}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
