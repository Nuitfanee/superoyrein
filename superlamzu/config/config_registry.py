"""LAMZU setting metadata and read-only typed snapshots.

The immutable dev registry is the organizational reference, not a wire ABI:
LAMZU keeps integer-ms debounce, exact CPI, native LOD and explicit saving.
No HID, builder or emulator is loaded to inspect the schema.
"""
from __future__ import annotations

from superlamzu.config import protocol as P

SCHEMA_VERSION = 1
LEGACY_TIMING = frozenset(('lock', 'lock-lead', 'tracking'))


def registry():
    def entry(name, label, kind, *, requires=0, saved="native", **kw):
        return dict(name=name, label=label, type=kind, requires=requires,
                    saved=saved, scope="global" if requires and name != "debounce" else "profile",
                    **kw)
    return [
        entry("dpi", "CPI 档位", "stages", min=1, max=5, cpi_max=P.NATIVE_CPI_MAX,
              equivalent_max=P.EQUIVALENT_CPI_MAX),
        entry("dpi-active", "当前 CPI 档", "int", min=1, max=5),
        entry("lod", "LOD 传感器档位", "enum",
              values=[label for label, _ in P.LOD_PRESETS], unit="mm",
              help="原生五档标签；PAW3950 raw扩展的物理高度尚未标定。"),
        *[entry(n, label, "bool") for n, label in (
            ("angle-snap", "直线修正"), ("motion-sync", "原生运动同步"),
            ("ripple", "原生纹波控制"), ("hyper", "原厂竞技模式（Hyper）"),
            ("competition", "原厂 20K FPS"), ("dpi-xy", "独立 XY CPI"))],
        entry("angle-tune", "角度调整", "int", min=-30, max=30, unit="deg"),
        entry("sleep", "休眠时间", "int", min=1, max=30, unit="min"),
        entry("speed-click", "Speed Click", "pair", fields=["left", "right"]),
        entry("debounce", "原生四参数去抖", "multi", requires=P.F_DB,
              fields=list(P.DB_NAMES), min=0, max=255, unit="ms"),
        entry("fps", "传感器帧率", "fps", requires=P.F_FPS, saved="explicit-advanced",
              min=0, max=254, custom_requires=P.F_FPS_CUSTOM,
              help="0=stock；{unit, slow, fast} 为自定义时序；其他数字 ID 取决于固件。请求读回不代表 SPI 已完成。"),
        entry("sync", "同步", "bool", requires=P.F_ADV_SAVED, saved="explicit-advanced", operation=P.SYNC),
        entry("lock", "无线调相", "bool", requires=P.F_LOCK, saved="explicit-advanced"),
        entry("lock-lead", "调相提前量", "int", requires=P.F_LOCK, saved="explicit-advanced",
              min=0, max=499, unit="us"),
        entry("tracking", "静止跟踪", "bool", requires=P.F_IDLE_TRACKING, saved="explicit-advanced"),
        entry("path", "运动路径", "enum", requires=P.F_MOTION_PATH, saved="explicit-advanced",
              values=["thread", "direct"]),
        entry("smoothing", "落地平滑", "enum", requires=P.F_SMOOTHING | P.F_ADV_SAVED,
              saved="all-advanced-on-change", values=["stock", "reduced"],
              help="应用此项会保存当前全部高级选择。"),
        entry("polling", "回报率", "enum", values=[125, 250, 500, 1000, 2000, 4000, 8000],
              unit="Hz", help="设备可能重新枚举，需要重新扫描。"),
    ]


def schema(mouse=None):
    return dict(schema_version=SCHEMA_VERSION, target="Thorn V2 / 00.00.01.16",
                settings=registry() if mouse is None else dump_settings(mouse))


def _cfg():
    from superlamzu.host import cfg
    return cfg


def capabilities(m):
    C = _cfg()
    try:
        return m.capabilities()
    except C.Unsupported:
        return dict(flags=0, preset_count=0)


def read_typed(m, name):
    if name == "dpi": return [list(x) for x in m.stages()]
    if name == "dpi-active": return m.active_stage()
    if name == "lod": return format(m.lod(), "g")
    if name == "sleep":
        seconds = m.sleep_seconds()
        if seconds % 60 or not 60 <= seconds <= 1800:
            raise _cfg().ProtocolError(f"native sleep value {seconds}s cannot be represented in whole minutes")
        return seconds // 60
    if name == "speed-click": return [bool(x) for x in m.speed_click()]
    if name == "debounce": return dict(zip(P.DB_NAMES, m.debounce_values()))
    if name == "fps":
        status = m.fps_status()
        return m.fps_custom_status()["recipe"] if status["requested"] == P.CUSTOM_FPS_ID else status["requested"]
    if name == "sync": return m.sync()["enabled"]
    if name == "lock": return m.lock_status()["enabled"]
    if name == "lock-lead": return m.lock_status()["lead_us"]
    if name == "tracking": return m.tracking_status()["enabled"]
    if name == "path": return m.motion_path()
    if name == "smoothing": return m.smoothing_status()["requested"]
    if name == "polling": return m.polling()
    if name == "angle-tune": return m.angle_tune()
    return bool(m.flag(name))


def dump_settings(m, caps=None):
    caps = capabilities(m) if caps is None else caps
    sync = m.probe_sync() if caps['flags'] & P.F_ADV_SAVED else None
    skipped = LEGACY_TIMING if sync is not None else {'sync'}
    # Unlike the donor's best-effort dump, communication errors are not hidden.
    return {r["name"]: sync['enabled'] if r['name'] == 'sync' else read_typed(m, r["name"])
            for r in registry() if r['name'] not in skipped and caps["flags"] & r["requires"] == r["requires"]}
