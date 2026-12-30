"""PONG SUPER CLI over exported Thumb images, without opening USB hardware."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from superlamzu.builds import pong_zero as build
from superlamzu.builds.hexfile import Image
from superlamzu.config import pong_saved, protocol as P, saved_v10
from superlamzu.config.pong_settings_checks import _boot, _mram
from superlamzu.config.product_version import version_bytes
from superlamzu.host import cfg, performance, record_tools
from superlamzu.inputs import pong_debounce as db
from superlamzu.platforms.emulation import Arm
from superlamzu.radio import pong_mouse_rf_checks as rf
from superlamzu.radio import pong_receiver_native as native
from superlamzu.radio.pong_live_delta import _QueueReplay
from superlamzu.radio.pong_receiver_channel_checks import JournalReplay
from superlamzu.radio.pong_receiver_staging_checks import ReceiverReplay
from superlamzu.sampling.pong_wired_phase import WIRED
from superlamzu.sensors.pong_cpi_checks import DRIVER_ID, DRIVER_POINTER, PAW3950_DRIVER
from superlamzu.sensors import pong_policy as policy
from superlamzu.sensors.pong_sensor_state import MAILBOX_BUSY
from superlamzu.targets import pong_zero as T


class Reports:
    def __init__(self, exchange):
        self.exchange, self.log, self.closes = exchange, [], 0

    def set_report(self, request):
        self.log.append(request)
        self.reply = self.exchange(request)

    def get_report(self):
        return b'\0' + self.reply

    def close(self):
        self.closes += 1


class ReceiverFeature:
    def __init__(self, cpu):
        self.cpu = cpu
        cpu.put32(native.HID_INSTANCE, 0x23017500)

    def _hid(self, handler, buffer):
        cpu = self.cpu
        cpu.put32(cpu.layout.stack, buffer)
        return cpu.run(handler, cpu.u32(native.HID_INSTANCE), 3, 0, 64)

    def send(self, report):
        cpu, source = self.cpu, 0x23018000
        cpu.uc.mem_write(source, report)
        assert self._hid(native.HID_SET, source) == 0 and cpu.byte(native.PENDING)
        cpu.ends.add(native.WORKER_END)
        try:
            cpu.run(native.THREAD)
            assert cpu.reg("pc") == native.WORKER_END and not cpu.byte(native.PENDING)
        finally:
            cpu.ends.remove(native.WORKER_END)

    def reply(self):
        output = 0x23018100
        assert self._hid(native.HID_GET, output) == 64
        return bytes(self.cpu.uc.mem_read(output, 64))

    def exchange(self, report):
        self.send(report)
        return self.reply()


def _reply(request, payload, status=0xA1):
    return bytes((status, request[1], request[2], len(payload), *request[4:6], *payload))


def _ops(endpoint):
    return [(q[2], q[5], q[7] if q[4] == P.GROUP else None) for q in endpoint.log]


def _lod_packets(endpoint):
    return [q for q in endpoint.log if q[4:6] in (b'\1\x08', b'\1\x88')]


def _bind_lod_sensor(board):
    # The fixture starts after cold profile loading, without probing sensors.
    board.cpu.uc.mem_write(DRIVER_ID, b'\3')
    board.cpu.put32(DRIVER_POINTER, PAW3950_DRIVER)


class CliCase(unittest.TestCase):
    def setUp(self):
        self.enumerate = self.enterContext(patch.object(cfg.hid, 'find_nodes', side_effect=AssertionError('offline')))
        self.open = self.enterContext(patch.object(cfg.hid, 'open_node', side_effect=AssertionError('offline')))
        self.enterContext(patch.object(cfg.time, 'sleep'))

    def cli(self, args, *, endpoint=None, via='wired', profile=None, selector='--mouse pong-zero',
            expect_open=True):
        prefix = ['--via', via, '--delay', '0', *selector.split()]
        if profile is not None:
            prefix += ['--profile', str(profile)]
        out, err = StringIO(), StringIO()
        with ExitStack() as ctx:
            if endpoint is not None:
                closer = endpoint.closes
                opener = 'open_receiver' if via == 'receiver' else 'open_sensor_mouse'
                opened = ctx.enter_context(patch.object(cfg, opener, return_value=endpoint))
            ctx.enter_context(redirect_stdout(out))
            ctx.enter_context(redirect_stderr(err))
            result = cfg.main([*prefix, *args.split()])
            if endpoint is not None:
                if not expect_open:
                    opened.assert_not_called()
                elif via == 'receiver':
                    opened.assert_called_once_with(None, family=cfg.PONG_MODEL)
                else:
                    opened.assert_called_once_with(cfg.PONG_MODEL, None)
                self.assertEqual(endpoint.closes, closer + int(expect_open))
        return result, out.getvalue(), err.getvalue()

    def succeeded(self, args, **kwargs):
        code, out, err = self.cli(args, **kwargs)
        self.assertEqual(code, 0, err)
        return out.rstrip()


class SelectionAndGuards(CliCase):
    def test_exact_pong_collections_and_pid_cannot_be_redirected(self):
        self.open.side_effect = None
        for role, pid, offset, opener in (
                (T.MOUSE, T.MOUSE_APP_PID, 0x0E0865AF, lambda node: cfg.open_sensor_mouse(cfg.PONG_MODEL, node)),
                (T.RECEIVER_CPURAD, T.RECEIVER_APP_PID, 0x0E0C32E2,
                 lambda node: cfg.open_receiver(node, family=cfg.PONG_MODEL))):
            config = Image(role.stock).get(offset, 20)

            def node(name, **kw):
                return cfg.hid.Node(name, name, kw.pop('vid', T.USB_VID), kw.pop('pid', pid), **kw)

            descriptor_node = node('exact', descriptor=config)
            vendor_node = node('hidapi', usage_page=0xFFFF, usage=0)
            others = [node('wrong-vendor', vid=0x37B0, descriptor=config),
                      node('other-role', pid=0x99, descriptor=config),
                      node('descriptor-fragment', descriptor=cfg.hid.CFG_DESC),
                      node('vendor-not-config', usage_page=0xFFFF, usage=1),
                      node('keyboard', usage_page=1, usage=6)]
            self.enumerate.side_effect = None
            for actual in (descriptor_node, vendor_node):
                self.enumerate.return_value = [*others, actual]
                self.assertIs(opener(None), self.open.return_value)
                self.enumerate.assert_called_with(T.USB_VID, pid)
                self.open.assert_called_with(actual)
            self.open.reset_mock()
            for other in others:
                with self.assertRaises(cfg.CfgError):
                    opener(other.path)
            self.enumerate.return_value = [descriptor_node, vendor_node]
            with self.assertRaisesRegex(cfg.CfgError, 'multiple PONG configuration'):
                opener(None)
            self.open.assert_not_called()

    def test_unsupported_calls_stop_before_device_discovery(self):
        for args in ('get sleep', 'profile', 'stats', 'channels', 'smoothing-apply reduced',
                     'smoothing-status', 'slot-sampling slot-first', 'reset-settings --yes',
                     'hop-table --receiver thorn', 'debounce-status', 'set debounce-pre 3', 'sync on',
                     'performance', 'path direct', 'live-delta on', 'sensor-policy --tune-2k-4k off',
                     'lock-lead 80', 'set lock on 80', 'tracking-set off', 'wired-phase on',
                     'link-policy --local', 'link-policy', 'fine-sof 43',
                     'advanced-record export unused.json'):
            with self.subTest(args=args):
                code, out, err = self.cli(args)
                self.assertNotEqual(code, 0)
                self.assertEqual(out, '')
                self.assertTrue(err)
        code, _, err = self.cli('caps --mouse thorn')
        self.assertEqual(code, 1)
        self.assertIn('conflicting', err)
        code, _, err = self.cli('caps', via='receiver', selector='')
        self.assertEqual(code, 1)
        self.assertIn('explicit --mouse', err)
        for command in ('link-policy auto --local', 'link-policy auto', 'link-policy recalibrate --local'):
            code, _, err = self.cli(command, via='receiver')
            self.assertNotEqual(code, 0)
            self.assertIn('not a PONG SUPER operation', err)
        self.enumerate.assert_not_called()

    def test_removed_apis_do_not_touch_the_transport(self):
        link = Mock()
        mouse = cfg.Mouse(link, model=cfg.PONG_MODEL)
        receiver = cfg.Receiver(link, model=cfg.PONG_MODEL)
        for action in (mouse.sync, mouse.live_delta, mouse.motion_path, mouse.sensor_policy,
                       mouse.smoothing_status, mouse.slot_sampling, mouse.lock_status, mouse.wired_phase,
                       receiver.fine_sof, lambda: performance.status(mouse, cfg.PONG_MODEL),
                       lambda: performance.link(receiver, cfg.PONG_MODEL)):
            with self.subTest(action=action), self.assertRaises(cfg.Unsupported):
                action()
        self.assertIsNone(mouse.probe_sync())
        link.xfer.assert_not_called()

    def test_offline_timing_preview_and_relay_native_operation_are_separate(self):
        preview = json.loads(self.succeeded('fps-hz 9000 --preview'))
        self.assertEqual(preview['estimate_basis'], 'shared-nominal')
        self.assertIs(preview['measured'], False)
        device = Reports(lambda _: self.fail('native settings must not reach the relay'))
        link = cfg.MouseRelayLink(device, 0, False, cfg.PONG_MODEL, cfg.PONG_MODEL)
        for packet in (cfg.native.pkt(2, 26, 1, 1, 1),
                       cfg.native.pkt(2, 3, 1, 8, 2, 0x8A, 0),
                       cfg.native.pkt(2, 2, 1, 0x88, 4, 0),
                       cfg.native.pkt(2, 2, 1, 0x88, 2, 0x8A),
                       cfg.native.pkt(2, 2, 1, 8, 2, 0x8A, 1)):
            with self.subTest(packet=packet[:9]), self.assertRaisesRegex(cfg.ProtocolError, 'only SLZ1'):
                link.xfer(packet)
        self.assertEqual(device.log, [])
        self.enumerate.assert_not_called()

    def test_wireless_lod_requires_an_explicit_profile_before_discovery(self):
        device = Reports(lambda req: self.fail(f'unexpected device request: {req.hex()}'))
        code, _, err = self.cli('get lod', via='receiver', endpoint=device, expect_open=False)
        self.assertNotEqual(code, 0)
        self.assertIn('requires --profile 1..3', err)
        self.assertEqual(device.log, [])
        self.enumerate.assert_not_called()

    def test_removed_sync_commands_fail_before_version_binding(self):
        peer = Reports(lambda req: self.fail(f'unexpected device request: {req.hex()}'))
        code, _, err = self.cli('sync on', via='receiver', endpoint=peer, expect_open=False)
        self.assertNotEqual(code, 0, err)
        self.assertIn('not a PONG SUPER operation', err)
        self.assertEqual(peer.log, [])

    def test_relay_write_checks_active_binding_and_caps(self):
        def rig(fault):
            peers = 0

            def exchange(req):
                nonlocal peers
                if req[2] == 1:
                    self.assertEqual(req, cfg.native.pkt(1, 6, 0, 0x8B, 2))
                    peers += 1
                    bound = not (fault == 'unbound' or fault == 'reassociation' and peers == 3)
                    pid = T.MOUSE_APP_PID if fault != 'wrong-pid' else 0x0040
                    return _reply(req, bytes((2, bound)) + pack('>HH', T.USB_VID, pid))
                op = req[7]
                if op == P.PRODUCT_VERSION:
                    if req[2] == 2 and fault == 'unlinked':
                        return b'\xa4' + req[1:]
                    bad = fault == ('receiver-version' if req[2] == 0 else 'mouse-version')
                    response = _reply(req, bytes((0, op)) + (b'\0\3\0' if bad else version_bytes('PONG_ZERO')))
                    return response[:-1] if req[2] == 0 and fault == 'short-version' else response
                self.assertEqual(req[2], 2)
                if op == P.CAPS:
                    flags = P.F_DB | (P.F_LOCK if fault == 'caps-extra' else 0)
                    return _reply(req, P.capabilities(flags, cpi_max=40000 if fault == 'caps-cpi' else 30000))
                self.assertEqual((op, req[6]), (P.DEBOUNCE, 2))
                if req[5] == P.SET:
                    self.assertEqual(req[8:12], bytes((0, 17, 20, 20)))
                    if fault == 'lost':
                        return b'\xa0' + req[1:]
                return _reply(req, bytes((2, 0, 17 if req[5] == P.SET else 2, 20, 20)))

            return Reports(exchange)

        for fault in ('receiver-version', 'short-version', 'unbound', 'wrong-pid', 'unlinked', 'mouse-version',
                      'caps-cpi', 'caps-extra', 'reassociation', 'lost'):
            with self.subTest(fault=fault):
                peer = rig(fault)
                code, _, err = self.cli('debounce-set --post 17', via='receiver', profile=2, endpoint=peer)
                self.assertNotEqual(code, 0, err)
                writes = [row for row in _ops(peer) if row[1] == P.SET]
                self.assertEqual(writes, [(2, P.SET, P.DEBOUNCE)] if fault in ('reassociation', 'lost') else [])
                if fault == 'reassociation':
                    self.assertEqual(_ops(peer)[-1], (1, 0x8B, None))

    def test_pong_record_codec_checks_both_layouts_and_reserved_bits(self):
        fields = dict(fps=255, custom=(41, 7, 2), landing=4, high_dpi=4, deadzone=3, downshift=1)
        current = pong_saved.encode_record(**fields)
        self.assertEqual(current[5:12], bytes((0xE4, 255, 4, 41, 7, 2, 1)))
        self.assertEqual(pong_saved.decode_record(current), fields)
        for direct in (0, 1):
            for delta in (0, 1):
                legacy = saved_v10.encode_record(fps=255, custom=(41, 7, 2), sync=True, downshift=1,
                                                 motion_path=direct, live_delta=delta)
                self.assertEqual(pong_saved.decode_record(legacy), dict(fps=255, custom=(41, 7, 2)))

        for offset, value in ((4, 10), (5, 1), (5, 5), (5, 5 << 3), (5, 2 << 6), (6, 1), (7, 5),
                              (8, 0), (9, 1), (10, 0), (11, 0), (11, 3), (11, 0x80), (12, 1), (13, 1)):
            invalid = bytearray(current)
            invalid[offset] = value
            invalid[14:] = (sum(invalid[:14]) + 0x5A5A).to_bytes(2, 'little')
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                pong_saved.decode_record(invalid)
        for field, invalid in (('landing', 8), ('high_dpi', 8), ('deadzone', 2), ('downshift', 2)):
            with self.subTest(field=field, value=invalid), self.assertRaises(ValueError):
                pong_saved.encode_record(**{field: invalid})
        with self.assertRaisesRegex(ValueError, 'checksum'):
            pong_saved.decode_record(current[:-1] + b'\x00')

    def test_saved_recipe_restore_requires_each_nonstock_capability(self):
        fields = dict(landing=2, high_dpi=1, deadzone=1, downshift=1)
        record = pong_saved.encode_record(**fields)
        mouse = Mock()
        mouse.capabilities.return_value = dict(flags=P.F_ADV_SAVED, preset_count=1)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'recipe.json'
            path.write_text(json.dumps(record_tools._document(cfg.PONG_MODEL, True, record)), encoding='utf-8')
            for i, field in enumerate(fields):
                with self.subTest(field=field):
                    mouse.sensor_recipe.return_value = dict(capabilities=0x0F ^ (1 << i))
                    with self.assertRaisesRegex(cfg.Unsupported, 'saved PONG sensor recipe'):
                        record_tools.run(mouse, cfg.PONG_MODEL, 'restore', path)
        mouse._global_extension.assert_not_called()


class ExportedThumb(CliCase):
    @classmethod
    def setUpClass(cls):
        tmp = cls.enterClassContext(TemporaryDirectory())
        mouse, _, _ = build._build_candidate_role(T.MOUSE.role)
        receiver, features, _ = build._build_candidate_role(T.RECEIVER_CPURAD.role)
        cls.mouse = Image(mouse.write(Path(tmp) / 'mouse.hex'))
        cls.receiver = Image(receiver.write(Path(tmp) / 'cpurad.hex'))
        cls.channels = features['channels']['R-OP17']

    def wired(self, record=b'\xff' * P.ADV_RECORD_BYTES):
        cpu = self.enterContext(Arm(self.mouse, layout=policy.replay_layout()))
        _mram(cpu, record)
        _boot(cpu)
        board = policy._PolicyReplay(cpu)
        cpu.uc.mem_write(WIRED, b'\1')
        board.post_native_mode(4)
        board.consume_sensor()

        def exchange(req):
            assert board.receive(req) == 0
            board.consume_report()
            return board.usb_reply()

        return board, Reports(exchange)

    def pair(self):
        mouse, _ = self.wired()
        c = mouse.cpu
        tx = _QueueReplay(c)
        rf.prepare(c)
        c.uc.mem_map(0x5F99C000, 0x1000)  # GRTC for the shared type-5 receive window.
        c.uc.mem_write(T.MOUSE_TRANSPORT, b'\1')
        c.uc.mem_write(WIRED, b'\0')
        r = self.enterContext(Arm(self.receiver, layout=native.replay_layout()))
        r.run(native.COLD_CLEAR, count=250000)
        receiver = ReceiverReplay(r)
        r.stub(native.WAIT)
        r.uc.mem_write(native.BOUND, pack('<BBHH', 1, 0, T.USB_VID, T.MOUSE_APP_PID))
        feature = ReceiverFeature(r)

        def radio_slot(*, motion=False):
            # Native motion creates upstream airtime for each downlink ACK.
            if motion:
                assert tx.send(1, -1) == 1
            c.run(rf.PICKER)
            data = tx.wire(8)
            assert 3 <= len(data) == data[0] + 1 <= 12, data.hex()
            ack = receiver.receive_irq(data)
            if r.byte(native.RX_RING) != r.byte(native.RX_RING + 1):
                assert receiver.decode() == 1
                if data[2] & 15 == 2:
                    receiver.usb_pop((0, 1, -1))
            c.setreg('ipsr', 60)
            try:
                rf.receive(c, ack)
            finally:
                c.setreg('ipsr', 0)
            if c.byte(rf.RX_RING) != c.byte(rf.RX_RING + 1):
                assert c.run(rf.RX_CONSUME) == 1

        def exchange(req):
            feature.send(req)
            initial = feature.reply()
            if req[2] != 2 or initial[0] != 0xA0:
                return initial
            for _ in range(16):
                radio_slot(motion=True)
                if c.byte(MAILBOX_BUSY):
                    break
            assert c.byte(MAILBOX_BUSY), req[:8].hex()
            mouse.consume_report()
            for _ in range(13):
                radio_slot()
                reply = feature.reply()
                if reply[0] != 0xA0:
                    return reply
            raise AssertionError(f'PONG paired reply stayed pending: {req[:8].hex()}')

        return mouse, receiver, Reports(exchange)

    def test_wired_capabilities_fps_and_profile_on_thumb(self):
        board, endpoint = self.wired()
        opts = dict(endpoint=endpoint)
        caps = json.loads(self.succeeded('caps --json --mouse pong-zero', selector='', via='auto', **opts))
        self.assertEqual((caps['profiles'], caps['cpi_max'], caps['cpi_step']), (3, 30000, 50))
        self.assertEqual(caps['flags'], P.F_DB | P.F_FPS | P.F_FPS_CUSTOM | P.F_ADV_SAVED)
        self.assertEqual(_ops(endpoint), [(0, P.GET, P.PRODUCT_VERSION), (0, P.GET, P.CAPS)])
        preview = json.loads(self.succeeded('fps-hz 9000 --preview'))
        for command, recipe in (
                ('fps-custom 41 2 2', dict(unit=41, slow=2, fast=2)),
                ('fps-custom 41 7 2', dict(unit=41, slow=7, fast=2)),
                ('fps-hz 9000', {key: preview[key] for key in ('unit', 'slow', 'fast')})):
            with self.subTest(command=command):
                selected = json.loads(self.succeeded(command, **opts))
                self.assertTrue(selected['pending'])
                self.assertEqual(selected['recipe'], recipe)
                board.consume_sensor()
                confirmed = json.loads(self.succeeded('fps-custom-status', **opts))
                self.assertEqual((confirmed['requested'], confirmed['applied'], confirmed['pending']),
                                 (P.CUSTOM_FPS_ID, P.CUSTOM_FPS_ID, False))
                self.assertEqual(confirmed['recipe'], recipe)
                self.assertFalse(confirmed['readback_valid'] or confirmed['readback_matches'])
        self.succeeded('fps-set stock', **opts)
        board.consume_sensor()
        self.assertEqual(self.succeeded('set debounce-pre 13', profile=3, **opts),
                         'pre=13ms post=2ms plock=20ms relock=20ms')
        self.assertEqual(self.succeeded('get debounce-pre', profile=3, **opts), '13')
        self.assertEqual(self.succeeded('get debounce-pre', profile=1, **opts), '0')
        self.assertTrue(all(row[0] == 0 and row[1] in (P.GET, P.SET) for row in _ops(endpoint)))
        self.assertFalse(any(r[5] == P.SET and r[7] == P.SAVE_ADVANCED for r in endpoint.log if r[6] == 0))

    def test_recipe_discovery_and_each_choice_over_wired_thumb(self):
        board, endpoint = self.wired()

        def report(command):
            return json.loads(self.succeeded(command, endpoint=endpoint))

        start = report('sensor-recipe')
        self.assertEqual(start['capabilities'], 0x0F)
        self.assertNotIn('ce_lite', start)
        stock = dict(landing='stock', high_dpi='stock', deadzone='stock', downshift='stock')
        self.assertEqual(start['requested'], stock)
        requested = stock.copy()
        for field, choices in (('landing', ('450', '12.5', '6.25')),
                               ('high_dpi', ('off', 'light', 'medium', 'heavy')),
                               ('deadzone', ('off', 'steady')), ('downshift', ('suppress',))):
            for choice in choices:
                with self.subTest(field=field, choice=choice):
                    requested[field] = choice
                    result = report(f"sensor-recipe --{field.replace('_', '-')} {choice}")
                    self.assertEqual(result['requested'], requested)
                    self.assertEqual(result['state'], 'pending')
                    board.consume_sensor()
                    applied = report('sensor-recipe')
                    self.assertEqual(applied['requested'], requested)
                    self.assertEqual(applied['generation'], result['generation'])
                    self.assertEqual(applied['state'], 'verified')
        result = report('sensor-recipe --landing stock --high-dpi stock --deadzone stock --downshift stock')
        self.assertEqual(result['requested'], stock)
        board.consume_sensor()
        self.assertEqual(report('sensor-recipe')['state'], 'stock')
        self.assertNotIn((0, P.SET, P.SAVE_ADVANCED), _ops(endpoint))

    def test_only_selected_debounce_field_changes_on_thumb(self):
        for via in ('wired', 'receiver'):
            with self.subTest(via=via):
                board, *_, endpoint = self.wired() if via == 'wired' else self.pair()
                opts = dict(via=via, endpoint=endpoint, profile=2)
                expected = bytearray(board.cpu.uc.mem_read(db.PROFILES, db._PROFILE_BYTES))
                for index, name in enumerate(('pre', 'post', 'plock', 'relock')):
                    value = 31 + index
                    self.succeeded(f'debounce-set --{name} {value}', **opts)
                    expected[db.PROFILE_DB - db.PROFILES + db.PROFILE_STRIDE + index] = value
                    self.assertEqual(board.cpu.uc.mem_read(db.PROFILES, len(expected)), expected)
                    self.assertEqual(self.succeeded(f'get debounce-{name}', **opts), str(value))

    def test_paired_writes_recheck_native_binding_and_read_back_on_thumb(self):
        _, _, endpoint = self.pair()
        opts = dict(via='receiver', endpoint=endpoint)
        self.assertIn('17', self.succeeded('debounce-set --post 17', profile=2, **opts))
        self.assertIn('17', self.succeeded('debounce-status', profile=2, **opts))
        recipe = self.succeeded('sensor-recipe --landing 6.25 --high-dpi heavy --deadzone steady '
                                '--downshift suppress', **opts)
        self.assertEqual(json.loads(recipe)['requested'],
                         dict(landing='6.25', high_dpi='heavy', deadzone='steady', downshift='suppress'))
        ops = _ops(endpoint)
        for index, (target, cmd, op) in enumerate(ops):
            if target == 2 and cmd == P.SET:
                self.assertEqual(ops[index-2:index], [(1, 0x8B, None), (2, P.GET, P.PRODUCT_VERSION)])
                self.assertEqual(ops[index+1:index+4],
                                 [(1, 0x8B, None), (2, P.GET, P.PRODUCT_VERSION), (2, P.GET, op)])

    def test_wired_lod_uses_saved_profile_values_on_thumb(self):
        board, endpoint = self.wired()
        _bind_lod_sensor(board)
        opts = dict(endpoint=endpoint)
        for command, raw, expected, profile in (
                ('set lod-mm 0.7', 0x87, '0.7 mm preset', None),
                ('set lod-mm 1', 0x01, '1 mm preset', 2),
                ('set lod-mm 2', 0x02, '2 mm preset', 2),
                ('set lod-mm 1.5', 0x8A, '~1.5 mm (estimated', 2),
                ('set lod-raw 255', 0xFF, '~13.2 mm (estimated', 2),
                ('set lod-raw 0x13', 0x13, 'raw 0x13 (no height estimate)', 2)):
            with self.subTest(command=command):
                endpoint.log.clear()
                self.assertIn(expected, self.succeeded(command, profile=profile, **opts))
                packet = cfg.native.pkt
                self.assertEqual(_lod_packets(endpoint),
                                 [packet(0, 2, 1, 8, profile or 1, raw),
                                  packet(0, 2, 1, 0x88, profile or 1, 0)])
                self.assertEqual(packet(0, 1, 0, 0x85) in endpoint.log, profile is None)
                self.assertEqual(self.succeeded('get lod-raw', profile=profile, **opts), f'0x{raw:02X}')
                self.assertIn(expected, self.succeeded('get lod-mm', profile=profile, **opts))
        for command in ('set lod-mm 1.2', 'set lod-mm nan', 'set lod-mm 13.3', 'set lod-raw 256'):
            with self.subTest(command=command):
                endpoint.log.clear()
                code, out, err = self.cli(command, profile=2, **opts)
                self.assertNotEqual(code, 0)
                self.assertEqual(out, '')
                self.assertTrue(err)
                self.assertEqual(_lod_packets(endpoint), [])
        self.assertIn('0.7 mm preset', self.succeeded('get lod', **opts))

    def test_lod_lost_ack_or_stale_readback_never_resends_set(self):
        for via, fault in (('wired', 'lost'), ('wired', 'wrong-profile'),
                           ('receiver', 'lost'), ('receiver', 'stale')):
            with self.subTest(via=via, fault=fault):
                board, *_, endpoint = self.wired() if via == 'wired' else self.pair()
                _bind_lod_sensor(board)
                exchange = endpoint.exchange

                def faulty(req):
                    reply = exchange(req)
                    if req[4:6] == b'\1\x08' and fault == 'lost':
                        return b'\xA0' + reply[1:]
                    if req[4:6] == b'\1\x88':
                        return (reply[:6] + b'\1' + reply[7:] if fault == 'wrong-profile' else
                                reply[:7] + b'\1' + reply[8:])
                    return reply

                endpoint.exchange = faulty
                code, out, err = self.cli('set lod 2', via=via, profile=2, endpoint=endpoint)
                self.assertNotEqual(code, 0)
                self.assertEqual(out, '')
                self.assertTrue(err)
                lod = _lod_packets(endpoint)
                self.assertEqual([q for q in lod if q[5] == 8],
                                 [cfg.native.pkt(2 if via == 'receiver' else 0, 2, 1, 8, 2, 2)])
                self.assertEqual(any(q[5] == 0x88 for q in lod), fault != 'lost')

    def test_wireless_lod_rechecks_peer_around_native_profile_write(self):
        board, _, endpoint = self.pair()
        _bind_lod_sensor(board)
        opts = dict(via='receiver', profile=2, endpoint=endpoint)
        self.assertIn('~1.5 mm (estimated; raw 0x8A)', self.succeeded('set lod-mm 1.5', **opts))
        packet = cfg.native.pkt
        binding = packet(1, 6, 0, 0x8B, 2)
        version = packet(2, 2, P.GROUP, P.GET, 0, P.PRODUCT_VERSION)
        self.assertEqual(endpoint.log[-6:], [
            binding, version, packet(2, 2, 1, 8, 2, 0x8A),
            binding, version, packet(2, 2, 1, 0x88, 2, 0),
        ])
        self.assertEqual(self.succeeded('get lod-raw', **opts), '0x8A')

    def test_saved_record_backup_and_restore_over_wired_thumb(self):
        fps = dict(fps=255, custom=(41, 7, 2))
        fields = dict(fps, landing=3, high_dpi=3, deadzone=1, downshift=1)
        legacy = saved_v10.encode_record(**fps, downshift=1, sync=True, motion_path=1, live_delta=1)
        for label, initial in (('new', b'\xff' * P.ADV_RECORD_BYTES), ('legacy', legacy)):
            with self.subTest(layout=label), TemporaryDirectory() as tmp:
                board, endpoint = self.wired(initial)
                opts = dict(endpoint=endpoint)
                path = Path(tmp) / 'saved.json'
                if label == 'new':
                    self.succeeded('sensor-recipe --landing 12.5 --high-dpi medium --deadzone off '
                                   '--downshift suppress', **opts)
                    board.consume_sensor()
                    self.succeeded('fps-custom 41 7 2', **opts)
                    board.consume_sensor()
                    self.succeeded('save-advanced', **opts)
                    raw = pong_saved.encode_record(**fields)
                else:
                    raw = legacy
                shown = json.loads(self.succeeded('saved-advanced', **opts))['settings']
                expected = dict(pong_saved.decode_record(raw), custom=[41, 7, 2])
                self.assertEqual(shown, expected)
                saved = json.loads(self.succeeded(f'advanced-record backup {path}', **opts))
                self.assertEqual((saved['model'], saved['pid'], saved['raw_hex']),
                                 (cfg.PONG_MODEL, T.MOUSE_APP_PID, raw.hex()))
                self.succeeded('fps-set stock', **opts)
                self.succeeded('sensor-recipe --landing stock --high-dpi stock --deadzone stock --downshift stock',
                               **opts)
                self.succeeded('save-advanced', **opts)
                endpoint.log.clear()
                restored = json.loads(self.succeeded(f'advanced-record restore {path}', **opts))
                self.assertTrue(restored['changed'] and restored['valid'])
                self.assertEqual((restored['reload'], restored['raw_hex']), ('cold-start', raw.hex()))
                self.assertEqual((0, P.GET, P.SENSOR_RECIPE) in _ops(endpoint), label == 'new')
                self.assertEqual(json.loads(self.succeeded('saved-advanced', **opts))['settings'], expected)

    def test_receiver_hop_table_shared_cli_persists_stock_and_custom(self):
        cpu = self.enterContext(Arm(self.receiver, layout=native.replay_layout()))
        receiver = JournalReplay(cpu, self.channels)
        receiver.cold()
        endpoint = Reports(ReceiverFeature(cpu).exchange)
        opts = dict(endpoint=endpoint, via='receiver', selector='')
        cli = 'hop-table --receiver pong-zero'
        configured = json.loads(self.succeeded(f'{cli} custom5 2480 2403 2468 2442 2417', **opts))
        self.assertEqual(configured['receiver'], cfg.PONG_MODEL)
        self.assertEqual(configured['saved_mhz'], [2480, 2403, 2468, 2442, 2417])
        self.assertEqual(_ops(endpoint), [(0, P.GET, P.PRODUCT_VERSION), (0, P.GET, P.CUSTOM5), (0, 0x81, None),
                                          (0, P.SET, P.CUSTOM5), (0, P.GET, P.CUSTOM5)])
        self.assertEqual(receiver.cold()['saved_mhz'], configured['saved_mhz'])
        stock = json.loads(self.succeeded(f'{cli} stock', **opts))
        self.assertEqual(stock['saved'], 'stock')
        self.assertEqual(receiver.cold()['saved'], 'stock')
        receiver.check_bounds()

if __name__ == '__main__':
    unittest.main()
