"""Static target-native clock choice; SUPER retains factory IRQ priorities."""

from superlamzu.targets import target as T
from superlamzu.builds.common import assemble


def _guard(builder, preimages):
    target = getattr(builder, 'target', T)
    for address, original in preimages.items():
        if builder.image.get(target.flash_source(address), len(original)) != original:
            raise ValueError(f'performance original changed at {address:#x}')


def install_global_clock(builder, spec, *, patch=None):
    """Select the native global boot request; retain its complete lifecycle."""
    _guard(builder, spec['preimages'])
    if spec['mhz'] != 320:
        raise ValueError('SUPER global boot choice is 320MHz')
    label = 'global HSFLL boot request 320MHz'
    if patch is None:
        builder.edit(spec['boot'], b'\0', label)
    else:
        patch(spec['boot'], b'\x03', b'\0', label)
    result = dict(mhz=320, boot=spec['boot'], init=spec['init'],
                  device=spec['device'], request=spec['request'],
                  modified_bytes=1, runtime_code_bytes=0)
    builder.performance = dict(getattr(builder, 'performance', {}),
                               global_clock=result)
    return result


def install_motion_irq(builder, target):
    spec = target.MOTION_IRQ_PRIORITY
    _guard(builder, spec['preimages'])
    level = spec['level']
    if level not in (4, 5):
        raise ValueError('unsupported SUPER movement IRQ choice')
    argument = (level - 11) & 7
    raw = assemble(f'mov.w r1,#{argument}', spec['read_site'])
    if len(raw) != 4:
        raise ValueError('movement IRQ priority instruction changed width')
    builder.edit(spec['read_site'], raw, 'movement read IRQ native priority')
    result = dict(level=level, read_irq=spec['read_irq'], read_site=spec['read_site'],
                  helper=spec['helper'], ipr=level << 5, hot_path_code_bytes=0)
    if 'spi_call' in spec:
        # r1=4 still configures SPIM INTEN before this call. Override it only
        # inside the connection adapter, not in the shared initialization body.
        for start, end in builder.pools:
            address = (start + 3) & ~3
            if address + 8 <= end:
                break
        else:
            raise ValueError('no proven pool fits movement SPI IRQ adapter')
        code = assemble([f'movs r1,#{argument}', f'b.w #{spec["helper"]:#x}'], address)
        if len(code) != 6:
            raise ValueError('movement SPI IRQ adapter changed size')
        stub = builder.alloc('motion_irq_connect', code + b'\0\0', alignment=4)
        if stub != address:
            raise ValueError('movement SPI IRQ allocation changed')
        builder.bl(spec['spi_call'], stub, 'movement SPI END IRQ native priority')
        result.update(spi_irq=spec['spi_irq'], spi_stub=stub, init_code_bytes=8)
    else:
        result['init_code_bytes'] = 0
    builder.performance = dict(getattr(builder, 'performance', {}),
                               motion_irq=result)
    return result


def install_thorn_mouse(builder):
    install_global_clock(builder, T.GLOBAL_CLOCK_MOUSE)


def install_maya_mouse(builder, target):
    """Retain the shared build entry without modifying LM20 initialization."""
    _guard(builder, target.MOTION_IRQ_PRIORITY['preimages'])
