"""Canonical immutable factory and evidence locations; no device operations."""
import re
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[2]
FACTORY_ROOT = WORKSPACE / 'firmware' / 'FACTORY'
EVIDENCE_ROOT = WORKSPACE / 'firmware' / 'EVIDENCE'
SUPER_ROOT = WORKSPACE / 'firmware' / 'SUPER'

VERSIONS = {
    'THORN_V2': '00.00.01.16',
    'MAYA_X_V2': '0.0.3.0',
    'MAYA_S_V2': '0.0.3.0',
    'PONG_ZERO': '00.00.04.11',
}
ROLES = {
    'THORN_V2': ('mouse', 'receiver_cpuapp', 'receiver_cpurad'),
    'MAYA_X_V2': ('mouse', 'receiver'),
    'MAYA_S_V2': ('mouse', 'receiver'),
    'PONG_ZERO': ('mouse', 'receiver_cpurad'),
}
PONG_FACTORY_FILES = {
    '00.00.04.00': {
        'mouse': 'PONG_ZERO_DM196_Mouse_54H_APP_v00.00.04.00_20261031.hex',
        'receiver_cpurad': 'PONG_ZERO_DM196_Dongle_54H_cpurad_App_v00.00.04.00_20261031.hex',
    },
    '00.00.04.11': {
        'mouse': 'PONG_ZERO_DM196_Mouse_54H_APP_v00.00.04.11_20261216.hex',
        'receiver_cpurad': 'PONG_ZERO_DM196_Dongle_54H_v00.00.04.11_20261216_1.hex',
    },
}


def component(model, role, *, version=None):
    """Resolve the physical part separately from its retail bundle."""
    if role not in ROLES.get(model, ()):
        raise ValueError(f'unsupported SUPER component: {model}/{role}')
    board = 'MAYA_X_V2' if role == 'receiver' else model
    if version is not None:
        if board != 'PONG_ZERO':
            raise ValueError('explicit component baseline requires PONG_ZERO')
        _identity(board, version)
    sensor = None
    if role == 'mouse':
        sensor = 'PAW3950' if model == 'PONG_ZERO' else 'PAW3955'
    return dict(project='SUPER', board=board, role=role, version=version or VERSIONS[board],
                mcu='nRF54H20' if board in ('THORN_V2', 'PONG_ZERO') else 'nRF54LM20',
                sensor=sensor)


def _identity(model, version=None):
    if model not in VERSIONS:
        raise ValueError(f'unknown firmware model: {model}')
    version = VERSIONS[model] if version is None else version
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){3}', version):
        raise ValueError('firmware version must contain four numeric components')
    if model == 'PONG_ZERO' and version not in PONG_FACTORY_FILES:
        raise ValueError(f'unknown PONG_ZERO firmware version: {version}')
    return model, version


def factory_directory(model, version=None):
    model, version = _identity(model, version)
    if (model, version) == ('PONG_ZERO', '00.00.04.00'):
        return FACTORY_ROOT / model
    return FACTORY_ROOT / model / version


def factory_path(model, role, version=None):
    model, version = _identity(model, version)
    if role not in ROLES[model]:
        raise ValueError(f'unknown {model} firmware role: {role}')
    if model == 'PONG_ZERO':
        return factory_directory(model, version) / PONG_FACTORY_FILES[version][role]
    return factory_directory(model, version) / f'LAMZU_{model}_{role.upper()}_FACTORY_{version}.hex'


def evidence_directory(model, version):
    model, version = _identity(model, version)
    return EVIDENCE_ROOT / model / version
