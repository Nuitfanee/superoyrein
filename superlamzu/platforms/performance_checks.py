"""Execute the selected native boot and IRQ initialization contracts."""

import struct

from superlamzu.targets import target as T
from superlamzu.builds.common import assemble
from superlamzu.platforms.emulation import Arm, MemoryLayout
from superlamzu.builds.verify import patched_image


NVIC_IPR = 0xE000E400
GLOBAL_LAYOUT = MemoryLayout(
    ram_regions=((0x23000000, 0x40000),), stack=0x23030000,
    stop=0x2303F000)


def _branch(image, address):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    instruction = next(Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS).disasm(
        image.get(address, 4), address))
    assert instruction.mnemonic in ('bl', 'b.w')
    return int(instruction.op_str[1:], 0) & ~1


def verify_clock(builder, spec, *, receiver=False):
    return verify_clock_images(patched_image(builder), builder.image, spec)


def verify_clock_images(image, original, spec):
    """Run the same native clock contract against a rebuilt or exported image."""
    assert original.get(spec['boot'], 2) == b'\x03\x20'
    assert image.get(spec['boot'], 2) == b'\0\x20'
    assert image.get(spec['table'], 16) == struct.pack(
        '<4I', 64000000, 128000000, 256000000, 320000000)
    # No init/service body changes accompany the one-byte selection.
    for lo, size in ((spec['init'], 124), (spec['request'], 42)):
        old, new = bytearray(original.get(lo, size)), image.get(lo, size)
        if lo <= spec['boot'] < lo + size:
            old[spec['boot'] - lo] = 0
        assert bytes(old) == new
    prefix_cases = 0
    for primask in (0, 1):
        with Arm(image, layout=GLOBAL_LAYOUT) as cpu:
            cpu.setreg('r5', 0x23025000)
            cpu.setreg('primask', primask)
            cpu.ends.add(spec['request'])
            cpu.run(spec['boot'] - 2)
            assert (cpu.reg('r0'), cpu.reg('r1'), cpu.reg('primask'),
                    cpu.reg('sp')) == (0, 0x23025000, primask, GLOBAL_LAYOUT.stack)
            prefix_cases += 1
    scenarios = (
        ('success', 0, 1, 0, False, False),
        ('request_rejected', 1, None, 0, False, False),
        ('response_rejected', 0, 0, 0, False, False),
        ('wait_timeout', 0, None, 0, False, False),
        ('manager_rejected', 0, 1, -12, False, False),
        ('registration_busy', 0, None, 0, True, False),
        ('final_registration_busy', 0, 1, 0, False, True),
    )
    rows = []
    for name, send_result, response, manager_result, busy, final_busy in scenarios:
        with Arm(image, layout=GLOBAL_LAYOUT) as cpu:
            data = original.u32(spec['device'] + 16)
            cpu.uc.mem_write(data, bytes(0x108))
            cpu.uc.mem_write(spec['ipc_state'], bytes(8))
            if busy:
                cpu.uc.mem_write(spec['ipc_state'] + 4, b'\1')
            packets, manager_calls, executed = [], [], set()

            def memset(c):
                c.uc.mem_write(c.reg('r0'), bytes((c.reg('r1') & 255,)) * c.reg('r2'))
                return c.reg('r0')

            def ipc(c):
                packets.append(bytes(c.uc.mem_read(c.reg('r0'), c.reg('r1'))))
                return send_result

            def manager(c):
                manager_calls.append((c.reg('r0'), c.reg('r1')))
                return manager_result

            def timeout(c):
                # The scheduler resumes this thread with its saved mask.
                c.setreg('basepri', 0)
                return -11 & 0xFFFFFFFF

            # The native init, register/unregister, request wrapper, response
            # callback and semaphore give/take execute. These are OS/SCFW
            # boundaries, not replacements for the driver's decisions.
            cpu.stub(spec['memset'], effect=memset)
            cpu.stub(spec['ipc_send'], effect=ipc)
            cpu.stub(spec['manager_init'], effect=manager)
            cpu.stub(spec['wait_scheduler'], effect=timeout)
            from unicorn import UC_HOOK_CODE

            def trace(uc, address, size, user):
                executed.add(address)
                if final_busy and address == spec['init'] + 108:
                    cpu.uc.mem_write(spec['ipc_state'] + 4, b'\1')

            cpu.add_hook(UC_HOOK_CODE, trace)
            cpu.uc.mem_write(0x23026000, bytes((response or 0,)))
            if response is not None and not send_result and not busy:
                assert cpu.preempt((spec['init'], (spec['device'],)),
                                   (spec['notify'], (0x23026000, data)),
                                   spec['wait'])
                result = cpu.reg('r0')
                assert spec['notify'] in executed and spec['wait'] in executed
            else:
                result = cpu.run(spec['init'], spec['device'], count=100000)
            expected = manager_result if manager_result else (
                0 if name == 'success' else -5)
            assert result == expected & 0xFFFFFFFF, (name, result, expected)
            assert cpu.reg('sp') == GLOBAL_LAYOUT.stack
            assert cpu.reg('primask') == 0 and cpu.reg('basepri') == 0, name
            if busy:
                assert not packets
            else:
                assert packets == [b'\x01\x09' + struct.pack('<I', data) + b'\0'], packets
                assert spec['request'] in executed
            if name == 'success':
                assert len(manager_calls) == 4
                assert cpu.byte(data + 0xC0) == 1
                assert cpu.byte(spec['ipc_state'] + 4) == 1
                assert cpu.u32(data + 0x100) == 0
            rows.append(dict(scenario=name, result=result, requests=len(packets),
                             native_notify=response is not None and not send_result and not busy))
    return dict(result='PASS', mhz=320, prefix_cases=prefix_cases,
                init_cases=len(rows), scenarios=rows,
                boundaries=['SCFW IPC transport', 'OS work memory clearing',
                            'OS onoff-manager setup', 'OS wait scheduling'])


def verify_native_rf_irq(builder, spec, *, layout):
    """Execute LM20's real flags=1 connections, distinct from flags=0."""
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from superlamzu.delivery.motion_priority_checks import admitted

    image = patched_image(builder)
    for address, original in spec['preimages'].items():
        assert builder.image.get(address, len(original)) == original, hex(address)
        assert image.get(address, len(original)) == original, hex(address)
    expected = [(site, irq, argument, 1)
                for site, irq, argument in spec['connect_sites']]
    assert [(irq, argument) for _, irq, argument, _ in expected] == [(133, 0), (138, 1)]
    for site, _, _ in spec['connect_sites']:
        assert _branch(image, site) == spec['helper'], hex(site)
    observed, masks = [], []
    native_cases = helper_cases = 0
    with Arm(image, layout=layout) as cpu:
        cpu.uc.mem_map(0x50000000, 0x200000)
        cpu.uc.mem_map(0xE000E000, 0x2000)
        cpu.uc.mem_map(0xFFC000, 0x1000)
        calls, previous = [], [None]

        def peripheral(uc, access, address, size, value, user):
            if address == spec['radio'] + 0x10 and value:
                cpu.put32(spec['radio'] + 0x220, 1)
                cpu.put32(spec['radio'] + 0x520, 0)

        def trace(uc, address, size, user):
            if address == spec['helper']:
                calls.append((previous[0], cpu.reg('r0'),
                              cpu.reg('r1'), cpu.reg('r2')))
            previous[0] = address

        # Only DISABLE completion is supplied; the original init, helper and
        # native interrupt register services execute without function stubs.
        cpu.add_hook(UC_HOOK_MEM_WRITE, peripheral,
                     begin=spec['radio'] + 0x10, end=spec['radio'] + 0x13)
        cpu.add_hook(UC_HOOK_CODE, trace)
        for primask in (0, 1):
            for basepri in (0, 0x60):
                for lifecycle in ('cold', 'wake', 'reinit'):
                    calls.clear()
                    cpu.setreg('primask', primask)
                    cpu.setreg('basepri', basepri)
                    cpu.uc.mem_write(NVIC_IPR + 133, b'\xE0')
                    cpu.uc.mem_write(NVIC_IPR + 138, b'\xE0')
                    # Canaries verify RF setup does not rewrite motion or
                    # optical IPRs; they do not claim receiver native levels.
                    for irq, value in ((202, 0xE0), (203, 0xE0), (206, 0xC0)):
                        cpu.uc.mem_write(NVIC_IPR + irq, bytes((value,)))
                    cpu.run(spec['timer_init'], count=100000)
                    cpu.run(spec['radio_init'], count=100000)
                    assert calls == expected, (lifecycle, calls, expected)
                    assert cpu.byte(NVIC_IPR + 133) == 0
                    assert cpu.byte(NVIC_IPR + 138) == 0x20
                    for irq, value in ((202, 0xE0), (203, 0xE0), (206, 0xC0)):
                        assert cpu.byte(NVIC_IPR + irq) == value
                    assert cpu.reg('primask') == primask
                    assert cpu.reg('basepri') == basepri
                    assert cpu.reg('sp') == layout.stack
                    assert cpu.u32(spec['radio'] + 0x500) == 9
                    assert cpu.u32(spec['radio'] + 0x704) == 1
                    assert cpu.u32(spec['timer'] + 0x510) == 5
                    assert admitted(cpu, cpu.byte(NVIC_IPR + 138), 7 << 5) == (not primask)
                    masks.append(dict(primask=primask, basepri=basepri,
                                      radio_admitted=not bool(primask)))
                    observed.extend(dict(site=site, irq=irq, argument=argument,
                                         flags=flags, ipr=argument << 5)
                                    for site, irq, argument, flags in calls)
                    native_cases += 1
                for irq, argument in ((133, 0), (138, 1)):
                    for flags in (0, 1):
                        cpu.run(spec['helper'], irq, argument, flags)
                        level = argument if flags else (argument + 11) & 7
                        assert cpu.byte(NVIC_IPR + irq) == level << 5
                        assert cpu.reg('primask') == primask
                        assert cpu.reg('basepri') == basepri
                        helper_cases += 1
    return dict(result='PASS', radio_level=1, timer_level=0,
                native_init_cases=native_cases, helper_flag_cases=helper_cases,
                observed_calls=observed, masks=masks,
                boundaries=['RADIO DISABLE completion'])


def verify_irq(builder, *, target=T, layout=None):
    spec = target.MOTION_IRQ_PRIORITY
    installed = getattr(builder, 'performance', {}).get('motion_irq')
    level = installed['level'] if installed else 7
    image = patched_image(builder)
    if layout is None:
        from superlamzu.platforms.emulation import THORN_LAYOUT
        layout = THORN_LAYOUT
    expected = (assemble(f'mov.w r1,#{(level - 11) & 7}', spec['read_site'])
                if installed else spec['preimages'][spec['read_site']])
    assert image.get(target.flash_source(spec['read_site']), 4) == expected
    assert image.get(target.flash_source(spec['helper']), 42) == spec['preimages'][spec['helper']]
    before = bytearray(builder.image.get(target.flash_source(spec['read_init']), spec['read_size']))
    after = image.get(target.flash_source(spec['read_init']), spec['read_size'])
    offset = spec['read_site'] - spec['read_init']
    before[offset:offset + 4] = expected
    assert bytes(before) == after
    if 'spi_call' in spec:
        if installed:
            stub = installed['spi_stub']
            assert _branch(image, spec['spi_call']) == stub
            assert image.get(stub, 6) == assemble(
                [f'movs r1,#{(level - 11) & 7}',
                 f'b.w #{spec["helper"]:#x}'], stub)
        else:
            assert image.get(spec['spi_call'], 4) == spec['preimages'][spec['spi_call']]
            assert 'motion_irq_connect' not in builder.symbols
        assert image.get(0x0E06CCC0, 12) == spec['preimages'][0x0E06CCC0]
        before = bytearray(builder.image.get(spec['spi_init'], spec['spi_size']))
        offset = spec['spi_call'] - spec['spi_init']
        before[offset:offset + 4] = image.get(spec['spi_call'], 4)
        assert bytes(before) == image.get(spec['spi_init'], spec['spi_size'])
    read_cases, setter_cases, spi_cases = 0, 0, 0
    with Arm(image, layout=layout) as cpu:
        cpu.uc.mem_map(0xE000E000, 0x2000)
        cpu.uc.mem_map(target.REPORT_TIMER, 0x1000)
        if target is not T:
            cpu.put32(target.REPORT_TIMER_POINTER, target.REPORT_TIMER)
        for primask in (0, 1):
            for basepri in (0, 0x60):
                cpu.setreg('primask', primask)
                cpu.setreg('basepri', basepri)
                cpu.uc.mem_write(spec['read_connected'],
                                 bytes(spec['read_connected_bytes']))
                cpu.uc.mem_write(NVIC_IPR + spec['read_irq'], b'\xE0')
                for lifecycle in ('cold', 'wake', 'reinit'):
                    cpu.run(spec['read_init'], count=100000)
                    assert cpu.byte(NVIC_IPR + spec['read_irq']) == level << 5
                    assert cpu.u32(target.REPORT_TIMER + 0x304) == 0x10000
                    assert cpu.u32(target.REPORT_TIMER + 0x540) == 1000
                    assert cpu.u32(target.REPORT_TIMER + 0x200) == 1
                    assert cpu.u32(target.REPORT_TIMER + 0x510) == 4
                    assert cpu.reg('primask') == primask and cpu.reg('basepri') == basepri
                    assert cpu.reg('sp') == layout.stack
                    if lifecycle == 'wake':
                        # A new device initialization repeats the real connect;
                        # ordinary timer restart retains its existing IPR.
                        cpu.uc.mem_write(spec['read_connected'],
                                         bytes(spec['read_connected_bytes']))
                    read_cases += 1
        for irq in ((308, 418, 421, 40, 44) if target is T else (202, 203, 206, 133, 138)):
            for helper_level in range(3, 8):
                cpu.run(spec['helper'], irq, (helper_level - 11) & 7, 0)
                assert cpu.byte(NVIC_IPR + irq) == helper_level << 5
                setter_cases += 1
    if 'spi_call' in spec:
        with Arm(image, layout=layout) as cpu:
            cpu.uc.mem_map(0xE000E000, 0x2000)
            cpu.uc.mem_map(0x5F800000, 0x200000)
            cpu.uc.mem_map(0x53000000, 0x100000)
            for address in spec['spi_services']:
                cpu.stub(address)
            for connected in (0, 1):
                cpu.put32(spec['spi_connected'], connected)
                if connected:
                    cpu.uc.mem_write(NVIC_IPR + spec['spi_irq'], bytes((level << 5,)))
                cpu.run(spec['spi_init'], count=100000)
                base = cpu.u32(spec['spi_device'])
                assert cpu.byte(NVIC_IPR + spec['spi_irq']) == level << 5
                assert cpu.u32(base + 0x304) == 4
                assert cpu.u32(base + 0x500) == 7
                spi_cases += 1
    result = dict(result='PASS', level=level, modified=bool(installed), read_init_cases=read_cases,
                  native_setter_cases=setter_cases, spi_init_cases=spi_cases,
                  hot_path_code_bytes=0)
    if hasattr(target, 'RF_IRQ_NATIVE'):
        result['native_rf'] = verify_native_rf_irq(
            builder, target.RF_IRQ_NATIVE, layout=layout)
        assert target.MOTION_PRIORITY_FIXTURE['radio_level'] == result['native_rf']['radio_level']
    return result


def verify(builder, *, target=T, layout=None):
    result = dict(irq=verify_irq(builder, target=target, layout=layout))
    if target is T:
        from superlamzu.delivery.motion_priority_checks import verify_thorn
        if 'global_clock' in getattr(builder, 'performance', {}):
            result['clock'] = verify_clock(builder, T.GLOBAL_CLOCK_MOUSE)
        result['motion_interleavings'] = verify_thorn(builder)
    return dict(result, result='PASS')
