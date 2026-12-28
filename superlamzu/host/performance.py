"""Capability-based performance settings for a local or relayed SUPER pair."""
from superlamzu.config import protocol as P
from . import cfg


DEVICES = {'thorn': 'THORN_V2', 'maya-x': 'MAYA_X_V2', 'maya-s': 'MAYA_S_V2'}
RELOCK = ('paused', 'capture', 'locked', 'adjusting')


def device_spec(model):
    return P.SUPER['devices'][DEVICES[model]]


def status(mouse, model, receiver=None):
    """Read independent choices and diagnostics; never change either endpoint."""
    if model == cfg.PONG_MODEL:
        raise cfg.Unsupported('performance is not a PONG SUPER operation')
    sync = mouse.probe_sync()
    state = dict(live_delta=mouse.live_delta()['enabled'], path=mouse.motion_path())
    diag = dict(connection='receiver' if receiver else 'wired')
    result = dict(model=model, settings=state, status=diag)
    if sync is not None:
        combined = sync_status(sync, model, receiver)
        state['sync'] = sync['enabled']
        diag.update(mouse=sync, receiver=combined.get('receiver'), overall=combined['overall'])
        if receiver and not (diag['receiver'] and diag['receiver']['capabilities'] & P.SUPER['capabilities']['follow']):
            diag['fallback'] = 'legacy-peer'
        try:
            diag['recipe'] = mouse.sensor_recipe()
        except (cfg.Unsupported, cfg.CfgRejected):
            pass
        saved = mouse.capabilities()['flags'] & P.F_ADV_SAVED
        result['persistence'] = 'advanced-save' if saved else 'session-only'
        return result

    local = link(mouse, model)
    caps = local['capabilities']
    peer = None
    if receiver is not None:
        try:
            peer = link(receiver, model)
        except (cfg.Unsupported, cfg.CfgRejected):
            pass
    lock = mouse.lock_status()
    state.update(lock=lock['enabled'], lead=lock['lead_us'], tracking=mouse.tracking_status()['enabled'],
                 wired_phase=mouse.wired_phase()['requested'], auto_link=local['requested'])
    diag.update(mouse=local, receiver=peer)
    if caps & P.SUPER['capabilities']['recipe']:
        diag['recipe'] = mouse.sensor_recipe()
    if caps & P.SUPER['capabilities']['first']:
        diag['sampling'] = mouse.slot_sampling()
        state['sampling'] = diag['sampling']['requested']
    if peer and peer['capabilities'] & P.SUPER['capabilities']['follow']:
        state['receiver'] = peer['requested']
    elif receiver:
        diag['fallback'] = 'legacy-peer'
    return result


def sync_status(mouse, model, receiver):
    """Both peers must independently report lock."""
    if model == cfg.PONG_MODEL:
        raise cfg.Unsupported('sync is not a PONG SUPER operation')
    if receiver is None:
        return dict(mouse, overall=mouse['state'])
    try:
        peer = link(receiver, model)
    except (cfg.Unsupported, cfg.CfgRejected):
        peer = None
    left = mouse['state'] == 'locked'
    follows = bool(peer and peer['capabilities'] & P.SUPER['capabilities']['follow'])
    right = follows and peer['effective'] and peer['relock'] == 'locked'
    if left != right:
        overall = 'partial'
    elif left:
        overall = 'locked'
    elif not mouse['enabled']:
        overall = 'pending-off' if follows and peer['requested'] else 'off'
    elif not follows or mouse['state'] == 'fallback':
        overall = 'fallback'
    else:
        overall = 'capture'
    return dict(mouse, receiver=peer, overall=overall)


def decode_page(data, page, receiver, platform):
    v = bytes(data)
    header = bytes((0, P.LINK_POLICY, P.LINK_POLICY_VERSION, page))
    if (len(v) != 16 or v[:4] != header or v[6:8] != bytes((int(receiver), platform))
            or page != 0 or v[9] > 1 or v[10] > v[9]
            or v[11] >= len(P.SUPER['link_reasons'])):
        raise cfg.ProtocolError('invalid link policy page, endpoint or version')
    result = dict(epoch=int.from_bytes(v[4:6], 'little'), capabilities=v[8], requested=bool(v[9] & 1),
                  effective=bool(v[10]), reason=P.SUPER['link_reasons'][v[11]])
    a, b, c, d = v[12:16]
    if not receiver:
        if b not in ((0, 2) if platform else (0, 1, 3)) or c or d:
            raise cfg.ProtocolError('invalid mouse sampling backend')
        result.update(lead_us=a or None, backend=P.SLOT_MODES[b])
    else:
        if (v[8] != 0x29 or result['epoch'] or a > 124 or b >= len(RELOCK) or c or d
                or result['effective'] and (b != 2 or v[11])):
            raise cfg.ProtocolError('invalid receiver link status')
        result.update(target_us=a, relock=RELOCK[b], phase_policy='fixed')
    return result


def link(device, model):
    if model == cfg.PONG_MODEL:
        raise cfg.Unsupported('link-policy is not a PONG SUPER operation')
    receiver = isinstance(device, cfg.Receiver)
    platform = device_spec(model)['platform']
    target = 0 if receiver else device.t

    args = (0, P.LINK_POLICY, P.LINK_POLICY_VERSION, 0)
    reply = device.l.xfer(cfg.native.pkt(target, len(args), P.GROUP, P.GET, *args))
    if len(reply) < 22 or reply[2:6] != bytes((target, 16, P.GROUP, P.GET)):
        raise cfg.ProtocolError('incorrect link policy reply envelope')
    result = decode_page(reply[6:22], 0, receiver, platform)
    if receiver:
        result['persistence'] = 'connection-only'
    return result
