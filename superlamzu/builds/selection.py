"""Resolve SUPER policies against actual role wiring and native image ownership."""
from dataclasses import dataclass
import json

from superlamzu.targets.firmware_catalog import component, factory_path
from .hexfile import Image


@dataclass(frozen=True)
class Feature:
    implementation: str
    default: str
    eligibility: str
    fallback: str
    code: str
    check: str
    resources: tuple = ()
    requires: tuple = ()
    excludes: tuple = ()
    state: str = 'installed'


FEATURES = ('stock', 'session', 'sensor', 'buttons', 'sampling', 'wired', 'motion',
            'frames', 'settings', 'link', 'usb', 'channels', 'ota', 'telemetry')


def _mouse(h20):
    platform = 'h20' if h20 else 'lm20'
    timer = 'TIMER130' if h20 else 'TIMER20'
    return {
        'session': Feature('原生堆与暖建队', '按需分配', '线程初始化成功', '保留原生队列',
                           f'delivery/{platform}_session', 'tests/test_settings' if h20 else 'X/tests/test_super',
                           ('queue2.tail', 'heap.owner')),
        'sensor': Feature('PAW3955 六字节读取与分项配方', '原厂 FPS，调校 05', '原生 worker 空闲',
                          '原厂配方，页未知时停读', 'sensors/recipe', 'sensors/recipe_checks',
                          ('sensor.worker', 'ADV_RAM+20..31')),
        'buttons': Feature('原厂光键判决与 24 槽边沿队列', '原厂扫描', '按键状态已确认',
                           '溢出后补最终键态', 'inputs/edge_queue', 'inputs/edge_queue_checks',
                           ('buttons.pending', 'ADV_RAM+164..167')),
        'sampling': Feature('CC6 时隙与首动' if h20 else 'split 与首动、8K CC6 预约', '同步关',
                            '无线有效参照；补读另需 direct 和预算' if h20 else '无线 direct、有效参照及预算', '原生周期',
                            'sampling/slot_sample' if h20 else 'X/first_sample',
                            'sampling/slot_sample_checks' if h20 else 'X/first_sample_checks',
                            (timer + '.CC0-3', 'sampling.irq', 'ADV_RAM+140..157'), ('session', 'sensor')),
        'wired': Feature('本体 SOF 调相，8K 对齐 125 µs', '同步关', 'EP81 活跃，FS 1K 或 HS 1/2/4/8K',
                         '原生周期，8K 为 115 µs' if h20 else '原生周期，8K 为 120 µs',
                         'sampling/wired_phase', 'sampling/wired_phase_checks',
                         ('wired.sof',), ('sampling',), ('wireless_phase',)),
        'motion': Feature('异步八槽' if h20 else '同步 direct', '线程' if h20 else 'direct',
                          '无线可选 direct' if h20 else '同步读成功', '线程按序消费' if h20 else '保留待发位移',
                          f'delivery/{platform}_motion', 'delivery/motion_checks' if h20 else 'X/tests/test_motion',
                          ('motion.owner',), ('session',)),
        'frames': Feature('单点与分片轮换' if h20 else '单点或双点与分片轮换', '相对 02',
                          '可选相对合帧', '原生相对帧',
                          f'radio/{platform}_frames', 'radio/live_delta_checks',
                          ('queue2.publish', 'ADV_RAM+43'), ('motion', 'buttons')),
        'settings': Feature('SLZ1 与 16B SLZ2 v11 保存', '冷启校验', '记录有效且能力匹配', '高级默认值',
                            'config/saved_v10_thumb', 'config/saved_v10_checks',
                            ('advanced.storage',), ('session',)),
        'ota': Feature('配套快传鼠标端', '待命', '配套确认并交还无线资源', '普通无线',
                       'updates/ota_mouse', 'updates/ota_pair_checks', ('maintenance.rx',),
                       ('session',), ('normal_radio',)),
    }


def _receiver(h20):
    return {
        'link': Feature('精细 SOF、AA 固定相位' if h20 else 'DPPI15、A8 固定相位',
                        '固定 30 µs' if h20 else '硬件同步',
                        '4/8K，SOF 有效，配套握手及新鲜运动，配置空闲',
                        '固定 30 µs 或原生粗调' if h20 else 'TIMER20 自清，旧配套原生',
                        'radio/link_control', 'radio/link_policy_checks',
                        ('TIMER131.CC0-3', 'radio.ack') if h20 else
                        ('TIMER20.CC3', 'DPPI15', 'radio.ack')),
        'usb': Feature('FIFO 与恢复续交' if h20 else '4K 首报直提、活跃期定时分频，8K 完成续提与 SOF 重试', '原生 EP81',
                       '请求可接纳', '保留队头重试', 'usb/receiver_h20' if h20 else 'usb/lm20',
                       'usb/receiver_delivery_checks' if h20 else 'X/tests/test_usb_handoff',
                       ('EP81.request', 'usb.retire')),
        'buttons': Feature('12 槽确认边沿', '启用', '前序键态已接纳', '溢出后补最终键态',
                           'usb/edge_queue', 'usb/edge_queue_checks',
                           ('usb.pending',), ('usb',)),
        'frames': Feature('原生相对报告', '相对 02', 'USB 队列接纳', '补交最终键态',
                          'usb/receiver_h20' if h20 else 'X/receiver',
                          'builds/receiver_checks' if h20 else 'X/tests/test_receiver',
                          ('rf.staging',), ('usb', 'buttons')),
        'channels': Feature('五频表 v6', '原厂', '五频合法且可保存', '原厂五槽',
                            'radio/receiver_channels', 'tests/test_receiver_hop_table',
                            ('hop.storage',), ('link',)),
        'ota': Feature('配套快传接收端', '待命', '配套就绪、无线独占', '普通无线',
                       'updates/receiver_ota_bulk', 'updates/ota_pair_checks', ('maintenance.tx',),
                       ('link',), ('normal_radio',)),
    }


def _pong(role, version):
    if role == 'mouse':
        return {
            'session': Feature('FPS 与 OTA 本机会话', '按需分配', '本机堆可用', '原厂参数',
                               'delivery/pong_session', 'tests/test_pong_session'),
            'sensor': Feature('PAW3950 FPS、四项传感器配方、多档 LOD 与全局 320 MHz', '跟随原厂', '显式选择',
                              '原厂配方', 'sensors/pong_policy', 'sensors/pong_policy_checks'),
            'buttons': Feature('四参数消抖与原生 Speed Click', '原厂档案', '活动档经原厂重载',
                                '原厂档案', 'inputs/pong_debounce', 'tests/test_pong_debounce'),
            'settings': Feature('SLZ1 与 SLZ2 高级保存', '冷启校验', '记录有效且能力匹配',
                                '原厂配方', 'config/pong_settings', 'config/pong_settings_checks'),
            'ota': Feature('变长 APP 查询与 H20 配套快传', '待命', '配套确认且鼠标交还无线资源',
                           '普通无线', 'updates/pong_ota', 'updates/pong_ota_install_checks'),
        }
    features = {
        'link': Feature('Q5 设置转发与全局 320 MHz', '原厂报告', '活动配套链路',
                        '原厂报告', 'radio/pong_receiver_relay', 'radio/pong_receiver_q5_checks'),
        'channels': Feature('五频表与本机自动保存', '原厂', '五频合法且可保存', '原厂五槽',
                            'radio/pong_receiver_channels', 'tests/test_pong_receiver_channels'),
        'ota': Feature('本机编号队列与 H20 配套快传', '待命', '配套就绪且无线独占',
                       '普通无线', 'updates/pong_ota_receiver', 'updates/pong_ota_install_checks'),
    }
    if version == '00.00.04.11':
        features['usb'] = Feature('USB 恢复后同步无线回报率', '原生 EP81', '恢复且无线已建链',
                                  '原生档位和交付', 'usb/pong_receiver_rate', 'usb/pong_receiver_rate_checks')
    return features


def declarations(identity):
    if identity['board'] == 'PONG_ZERO':
        return _pong(identity['role'], identity['version'])
    h20 = identity['mcu'] == 'nRF54H20'
    if identity['role'] == 'receiver_cpuapp':
        return {'stock': Feature('CPUAPP 原厂沿用', '原厂', '完整原像', '原厂',
                                 'builds/receiver', 'builds/receiver_checks', state='stock')}
    return _mouse(h20) if identity['sensor'] else _receiver(h20)


def _path(module):
    if module.startswith('X/'):
        return 'references/MAYA_X_V2/' + module[2:] + '.py'
    return ('' if module.startswith('tests/') else 'superlamzu/') + module + '.py'


def resolve(identity, choices, wiring):
    if set(choices) != set(wiring) or set(choices) != set(declarations(identity)):
        raise ValueError('installed features differ from SUPER selection')
    owners = {}
    rows = {k: {'state': 'not_applicable'} for k in FEATURES}
    rows['telemetry'] = {'state': 'not_built'}
    for name, rule in choices.items():
        if set(rule.requires) - choices.keys() or set(rule.excludes) & choices.keys():
            raise ValueError(f'{name}: incompatible feature selection')
        for resource in rule.resources:
            if resource in owners:
                raise ValueError(f'{resource} claimed by {owners[resource]} and {name}')
            owners[resource] = name
        evidence = wiring[name]
        if not isinstance(evidence, list) or not evidence or not all(isinstance(e, str) and e for e in evidence):
            raise ValueError(f'missing wiring evidence for {name}')
        rows[name] = dict(state=rule.state, implementation=rule.implementation, default=rule.default,
                          eligibility=rule.eligibility, fallback=rule.fallback, code=_path(rule.code),
                          check=_path(rule.check), resources=list(rule.resources), requires=list(rule.requires),
                          excludes=list(rule.excludes), evidence=evidence)
    return dict(schema=1, identity=identity, features=rows)


def _check_allocations(builder):
    used = set()
    for block in builder.allocations:
        name, start = block['name'], int(block['address'], 16)
        runtime = int(block.get('runtime', block['address']), 16)
        span = range(start, start + block['bytes'])
        if not span or used.intersection(span) or any(
                a not in builder.changes and a not in builder.image.mem for a in span):
            raise ValueError(f'overlapping or undefined allocation: {name}')
        used.update(span)
        # H20 also records inline veneers in the original SOF callback.
        if name in builder.symbols or start >= builder.image.end:
            if builder.symbols.get(name) != runtime:
                raise ValueError(f'unbound SUPER allocation: {name}')


def inspect_builder(builder, model, role, *, replay=False):
    identity = component(model, role)
    original = Image(factory_path(identity['board'], role))
    if ((model, role) != builder.component or builder.image.entry != original.entry
            or builder.image.mem != original.mem):
        raise ValueError('SUPER builder does not match factory role')
    _check_allocations(builder)
    if model == 'THORN_V2':
        from . import h20_wiring
        wiring = h20_wiring.inspect(builder, model, role, replay=replay)
    else:
        from . import lm20_wiring
        wiring = lm20_wiring.inspect(builder, model, role)
    return resolve(identity, declarations(identity), wiring)


def check_record(record, model, role):
    identity = component(model, role)
    if not isinstance(record, dict) or not isinstance(record.get('features'), dict):
        raise ValueError(f'missing SUPER implementation: {model}/{role}')
    wiring = {k: row.get('evidence') for k, row in record['features'].items()
              if isinstance(row, dict) and row.get('state') in ('stock', 'installed')}
    if record != resolve(identity, declarations(identity), wiring):
        raise ValueError(f'stale SUPER implementation: {model}/{role}')


def verify_sidecar(builder, path, model, role):
    sidecar = json.loads(path.with_suffix('.json').read_bytes())
    if sidecar.get('implementation') != builder.implementation(model, role, replay=True):
        raise ValueError(f'SUPER implementation differs from rebuilt wiring: {model}/{role}')
