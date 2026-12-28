"""THORN queue inventory, native allocator and MPU preimages."""
import struct

from superlamzu.targets import target as T

ADV_RAM, ADV_BYTES, Q2 = T.ADV_RAM, T.ADV_BYTES, T.RADIO_QUEUE2
STATE_PTR, STATE_ALLOC = T.SNAPSHOT_POINTER, T.NATIVE_ALLOC


def memory_evidence(image):
    """Fail closed if queue descriptors/pointer inventory differ from this image.

    All seven exact references to the queue-array base are accounted for; no
    interior absolute pointers address reclaimed payload slots. CPU tests cover
    all target queue accessors and capacity wraparound, not only init/push/pop.
    """
    refs = tuple(a for a in range(image.base, image.end - 3)
                 if image.get(a, 4) == struct.pack('<I', 0x2300D83B))
    expected = (0x0E073F50, 0x0E073FD0, 0x0E08C59C, 0x0E08C5FC,
                0x0E08C650, 0x0E08C6BC, 0x0E08C6F0)
    if refs != expected:
        raise ValueError('queue-array reference inventory changed')
    interiors = []
    for a in range(image.base, image.end - 3):
        value = int.from_bytes(image.get(a, 4), 'little')
        if Q2 + 10 <= value < Q2 + 298:
            interiors.append((a, value))
    if interiors:
        raise ValueError(f'queue2 payload pointer aliases: {interiors}')
    if image.get(0x0E073F2C, 22) != bytes.fromhex(
            '16bf1821082211714ff00c0104fb00f008bf83f85822'):
        raise ValueError('queue2 capacity-8 initialization changed')
    # Include every direct call and the one literal veneer to the variable
    # writer. This inventory is target-specific, not a general free-RAM guess.
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    targets = {0x0E073F0C, 0x0E073F54, 0x230039B8, 0x23003A2C,
               0x23003A8C, 0x23003AE0, 0x23003B4C, 0x230057D8}
    calls = []
    for a in range(image.base, image.end - 3, 2):
        if int.from_bytes(image.get(a, 2), 'little') & 0xF800 != 0xF000:
            continue
        runtime = (T.RAM_RUN + a - T.RAM_SRC
                   if T.RAM_SRC <= a < T.RAM_SRC + T.RAM_LEN else a)
        ins = next(cs.disasm(image.get(a, 4), runtime), None)
        if ins and ins.mnemonic in ('bl', 'b.w'):
            target = int(ins.op_str.lstrip('#'), 0)
            if target in targets:
                calls.append((runtime, target))
    expected_calls = [(0x0E07F876, 0x0E073F0C), (0x23002D3A, 0x230057D8),
        (0x23002D7C, 0x230039B8), (0x23002D8E, 0x23003A2C),
        (0x23002DA4, 0x230039B8), (0x23002DE4, 0x23003B4C),
        (0x2300310C, 0x23003AE0), (0x23003148, 0x23003A8C),
        (0x2300316A, 0x23003A8C), (0x23003184, 0x23003A8C),
        (0x23003356, 0x23003B4C), (0x2300348C, 0x23003B4C),
        (0x23003498, 0x23003B4C)]
    if calls != expected_calls or image.u32(T.flash_source(0x230057DC)) != 0x0E073F55:
        raise ValueError('queue accessor call/veneer inventory changed')
    return dict(base=ADV_RAM, bytes=ADV_BYTES, queue2=Q2, queue3=Q2+298,
                raw_payload_end=Q2+10+8*12, pointer_references=list(refs),
                capacity=8, record_bytes=12, absolute_payload_aliases=interiors,
                direct_calls=calls, variable_writer_veneer=0x230057D8,
                functions=[0x0E073F0C, 0x0E073F54, 0x230039B8,
                           0x23003A2C, 0x23003A8C, 0x23003AE0, 0x23003B4C])


def state_memory_evidence(image):
    """Reuse three already-proven data bytes and the target's normal allocator.

    RAM code padding is deliberately excluded: the stock MPU makes it RO.
    The three bytes store the low 24 bits of a 0x23xxxxxx RAM pointer; zero is
    unallocated. No extra queue slots or settings storage are taken.
    """
    if STATE_PTR != Q2+10+8*12 or STATE_PTR+3 != ADV_RAM:
        raise ValueError('state pointer overlaps live queue/runtime bytes')
    expected = bytes.fromhex('02460021014b024806f03dbfd5fa070e747b0023')
    if image.get(STATE_ALLOC, len(expected)) != expected:
        raise ValueError('native allocation wrapper changed')
    if image.get(T.NATIVE_FREE, len(T.NATIVE_FREE_PREIMAGE)) != T.NATIVE_FREE_PREIMAGE:
        raise ValueError('native heap release wrapper changed')
    # Keep the original MPU descriptor intact; never relax its permissions.
    descriptor = struct.unpack('<III', image.get(0x0E088AB0, 12))
    if descriptor != (0x23000C60, 0x4BE0, 0x10006):
        raise ValueError('native RAM-code protection descriptor changed')
    return dict(pointer=STATE_PTR, pointer_bytes=3,
                storage_bytes=T.SNAPSHOT_STORAGE_BYTES,
                pointer_address_bits=20, pointer_byte2_flags=dict(direct=0x10, report_owner=0x20),
                owner='native heap; lazily allocated once per power session',
                allocator=STATE_ALLOC, allocation_failure='feature remains inactive',
                readonly_code_region=dict(base=descriptor[0], bytes=descriptor[1], attributes=descriptor[2]))
