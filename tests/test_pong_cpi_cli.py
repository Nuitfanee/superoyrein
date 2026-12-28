"""Shared CLI CPI writes through the exported PONG Mouse Feature handler."""
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from superlamzu.builds import pong_zero as build
from superlamzu.builds.hexfile import Image
from superlamzu.config import protocol as abi
from superlamzu.host import cfg
from superlamzu.inputs import pong_debounce as db
from superlamzu.platforms.emulation import Arm
from superlamzu.sensors.paw3950 import CPI_COMMIT_REGISTER, CPI_REGISTERS, encode_xy
from superlamzu.sensors import pong_cpi_checks as cpi, pong_policy as policy
from superlamzu.targets import pong_zero as T

import test_pong_cli as cli


def _cpi_write(request):
    return request[4] == 1 and request[5] in (1, 2)


def _cpi_writes(endpoint):
    return [request for request in endpoint.log if _cpi_write(request)]


class ExportedCpi(cli.CliCase):
    @classmethod
    def setUpClass(cls):
        temp = cls.enterClassContext(TemporaryDirectory())
        mouse, _, _ = build._build_candidate_role(T.MOUSE.role)
        cls.stock = mouse.image
        cls.mouse = Image(mouse.write(Path(temp) / 'mouse.hex'))

    def wired(self):
        cpu = self.enterContext(Arm(self.mouse, layout=policy.replay_layout()))
        board = policy._PolicyReplay(cpu)
        self.assertEqual(cpu.run(T.MOUSE_HEAP_INIT), 0)
        cpu.uc.mem_write(policy.READY, b'\1')
        cpu.uc.mem_write(db.PROFILES, self.stock.get(db._FACTORY_PROFILES, db._PROFILE_BYTES))
        cpu.uc.mem_write(policy.FIRST_ORIGIN, b'\1')
        cpu.uc.mem_write(cpi.DRIVER_ID, b'\3')
        cpu.put32(cpi.DRIVER_POINTER, cpi.PAW3950_DRIVER)
        for service in (db._SAVE_DELAY, 0x0E06DF54):
            cpu.stub(service)

        def exchange(request):
            self.assertEqual(board.receive(request), 0)
            board.consume_report()
            reply = board.usb_reply()
            if _cpi_write(request) and board.pending_sensor():
                self.assertEqual(board.pending_sensor(), 1)
                board.consume_sensor()
            return reply

        return board, cli.Reports(exchange)

    def assert_native_cpi(self, board, xy):
        expected = list(zip(CPI_REGISTERS, encode_xy(*xy))) + [(CPI_COMMIT_REGISTER, 1)]
        writes = [event[2:4] for event in board.sensor.events if event[:2] == ("w", 0)]
        self.assertTrue(any(writes[i:i + len(expected)] == expected for i in range(len(writes))))
        self.assertFalse([event for event in board.sensor.events
                          if event[:2] == ("r", 0) and event[2] in CPI_REGISTERS])
        self.assertEqual(board.sensor.committed_resolution, encode_xy(*xy))
        self.assertEqual(board.sensor.page, 0)
        self.assertFalse(board.cpu.u32(policy.SENSOR_OWNED))

    def test_replace_sixth_stage_preserves_five_and_applies_xy(self):
        board, endpoint = self.wired()
        self.assertEqual(self.succeeded('dpi-set 50x30000 --stage 6 --activate', endpoint=endpoint),
                         'stage 6: 50x30000 OK')
        expect = (400, 400, 800, 800, 1600, 1600, 3200, 3200, 6400, 6400, 50, 30000)
        stages, activate = _cpi_writes(endpoint)
        self.assertEqual(stages[:32], b'\0\0\0\x1A\1\1\1\6' + pack('>12H', *expect))
        self.assertEqual(activate, cfg.native.pkt(0, 2, 1, 2, 1, 6))
        self.assertIn(cfg.native.pkt(0, 1, 0, 0x85), endpoint.log)
        self.assertEqual(endpoint.log[endpoint.log.index(stages) + 1],
                         cfg.native.pkt(0, 10, 1, 0x81, 1, 6))
        self.assertEqual(endpoint.log[endpoint.log.index(activate) + 1],
                         cfg.native.pkt(0, 2, 1, 0x82, 1))
        self.assert_native_cpi(board, (50, 30000))

    def test_dpi_accepts_each_axis_at_opposite_limits(self):
        board, endpoint = self.wired()
        self.assertEqual(self.succeeded('dpi 800 7000x6950 30000x50', profile=1, endpoint=endpoint),
                         'CPI stages: 800 7000x6950 30000x50 OK')
        write, = _cpi_writes(endpoint)
        self.assertEqual(write[2:20], b'\0\x0e\1\1\1\3' + pack('>6H', 800, 800, 7000, 6950, 30000, 50))
        self.assertEqual(endpoint.log[:2], [cfg.native.pkt(0, 2, abi.GROUP, abi.GET, 0, op)
                                            for op in (abi.PRODUCT_VERSION, abi.CAPS)])
        self.assertNotIn(cfg.native.pkt(0, 1, 0, 0x85), endpoint.log)
        self.assert_native_cpi(board, (30000, 50))

    def test_each_stage_count_has_an_exact_native_write_length(self):
        board, endpoint = self.wired()
        for count in range(1, 7):
            with self.subTest(count=count):
                stage = ' '.join(f'{400 + 50*n}x{800 + 50*n}' for n in range(count))
                endpoint.log.clear()
                self.assertEqual(self.succeeded(f'dpi {stage}', profile=1, endpoint=endpoint),
                                 f'CPI stages: {stage} OK')
                writes = [request for request in _cpi_writes(endpoint) if request[5] == 1]
                self.assertEqual(len(writes), 1)
                request = writes[0]
                length = 2 + 4 * count
                self.assertEqual(request[3:8], bytes((length, 1, 1, 1, count)))
                before = bytes(board.cpu.uc.mem_read(db.PROFILES, db._PROFILE_BYTES))
                for invalid in {length - 1, length + 1, 26} - {length}:
                    reply = endpoint.exchange(request[:3] + bytes((invalid,)) + request[4:])
                    self.assertEqual(reply[0], 0xA2)
                    self.assertFalse(board.pending_sensor())
                    self.assertEqual(board.cpu.uc.mem_read(db.PROFILES, db._PROFILE_BYTES), before)

    def test_reducing_stage_count_falls_back_to_first(self):
        board, endpoint = self.wired()
        self.assertEqual(self.succeeded('dpi 30000x50', endpoint=endpoint), 'CPI stages: 30000x50 OK')
        _, activate = _cpi_writes(endpoint)
        self.assertEqual(activate, cfg.native.pkt(0, 2, 1, 2, 1, 1))
        self.assert_native_cpi(board, (30000, 50))

    def test_activate_stage_without_rewriting_cpi_values(self):
        board, endpoint = self.wired()
        self.assertEqual(self.succeeded('dpi-active 6', endpoint=endpoint), 'active stage: 6 OK')
        self.assertEqual(_cpi_writes(endpoint), [cfg.native.pkt(0, 2, 1, 2, 1, 6)])
        self.assert_native_cpi(board, (30000, 30000))

    def test_rejects_invalid_axis_values_stage_count_and_nonwired_route(self):
        board, endpoint = self.wired()
        profile = bytes(board.cpu.uc.mem_read(db.PROFILES, db._PROFILE_BYTES))
        for command in ('dpi 49x50', 'dpi 50x49', 'dpi 30050x50', 'dpi 50x30050',
                        'dpi 125x800', 'dpi-set 800x805 --stage 6',
                        'dpi 42000x50', 'dpi 50x42000', 'dpi 50 50 50 50 50 50 50'):
            with self.subTest(command=command):
                endpoint.log.clear()
                code, out, err = self.cli(command, endpoint=endpoint)
                self.assertNotEqual(code, 0)
                self.assertEqual(out, '')
                self.assertIn('CPI', err)
                self.assertEqual(_cpi_writes(endpoint), [])
        self.assertEqual(bytes(board.cpu.uc.mem_read(db.PROFILES, db._PROFILE_BYTES)), profile)
        self.assertFalse(board.pending_sensor())
        for command in ('dpi 50x30000', 'dpi-set 50x30000'):
            code, _, err = self.cli(command, via='receiver')
            self.assertNotEqual(code, 0, err)
        self.open.assert_not_called()

    def test_capability_geometry_mismatch_blocks_write(self):
        _, endpoint = self.wired()
        exchange = endpoint.exchange

        def wrong_geometry(request):
            reply = exchange(request)
            if request[4:8] == bytes((abi.GROUP, abi.GET, 0, abi.CAPS)):
                caps = abi.decode_capabilities(reply[6:18])
                return cli._reply(request, abi.capabilities(caps['flags'], cpi_max=42000))
            return reply

        endpoint.exchange = wrong_geometry
        code, _, err = self.cli('dpi 800', endpoint=endpoint)
        self.assertNotEqual(code, 0, err)
        self.assertEqual(_cpi_writes(endpoint), [])

    def test_lost_native_write_ack_is_submitted_once(self):
        board, endpoint = self.wired()
        exchange = endpoint.exchange

        def lost_ack(request):
            reply = exchange(request)
            return b'\xA0' + reply[1:] if _cpi_write(request) else reply

        endpoint.exchange = lost_ack
        code, _, err = self.cli('dpi-set 50x30000', endpoint=endpoint)
        self.assertNotEqual(code, 0, err)
        self.assertEqual(len(_cpi_writes(endpoint)), 1)
        self.assert_native_cpi(board, (50, 30000))

    def test_stage_list_readback_requires_matching_target_profile_and_length(self):
        for field, value in ((2, 2), (3, 13), (6, 2), (7, 7)):
            with self.subTest(field=field):
                _, endpoint = self.wired()
                exchange = endpoint.exchange

                def corrupt_readback(request):
                    reply = exchange(request)
                    if request[4:6] == b'\1\x81' and _cpi_writes(endpoint):
                        return reply[:field] + bytes((value,)) + reply[field + 1:]
                    return reply

                endpoint.exchange = corrupt_readback
                code, out, err = self.cli('dpi 800x850 900x950 1000x1050', endpoint=endpoint)
                self.assertNotEqual(code, 0)
                self.assertEqual(out, '')
                self.assertIn('PONG CPI', err)
                self.assertEqual(len(_cpi_writes(endpoint)), 1)
