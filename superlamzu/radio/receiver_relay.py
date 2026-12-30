"""Preserve the declared SLZ1 payload on the native target2 downlink."""
from superlamzu.config import protocol as p


def install(builder, spec):
    site = spec['site']
    for address, raw in spec['guards'].items():
        if builder.image.get(address, len(raw)) != raw:
            raise ValueError(f'receiver relay preimage changed at {address:#x}')

    # The connected target2 branch has r4=report, r3=0. Stock scans for the
    # last nonzero byte, which can drop the entire last four-byte RF fragment.
    # Skip only that scan; the native copy, fragmenter and queue still own TX.
    entry = builder.code('receiver_slz1_relay', [
        'ldrb r0,[r4,#3]', 'ldrb r1,[r4,#4]', f'cmp r1,#{p.GROUP}', 'bne native',
        'ldrb r1,[r4,#5]', f'cmp r1,#{p.GET}', 'beq slz1', f'cmp r1,#{p.SET}', 'bne native',
        'slz1:', 'cmp r0,#2', 'blo reject', 'cmp r0,#58', 'bhi reject',
        'mov r2,r0', f'b.w #{spec["copy"]:#x}',
        'native:', 'mov r2,r3', f'b.w #{site+4:#x}',
        'reject:', 'movs r2,#0xa2', 'strb r2,[r4]', f'b.w #{spec["done"]:#x}'])
    builder.branch(site, entry, 'forward SLZ1 including trailing zeros on the paired mouse link')
