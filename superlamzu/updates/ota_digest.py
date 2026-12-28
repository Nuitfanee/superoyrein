"""SHA-256 over mapped OTA staging bytes, using caller-owned workspace."""
import struct

from superlamzu.platforms.thumb import call


WORK_BYTES = 352
_INITIAL = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_ROUNDS = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def install(b, target):
    """Generate sha256(r0=input, r1=bytes, r2=word-aligned workspace).

    Both inputs are word-aligned. The input length is below 2**29; the output
    is the first 32 workspace bytes in the standard SHA-256 byte order.
    """
    iv = b.alloc('ota_sha256_iv', struct.pack('<8I', *_INITIAL), alignment=4)
    constants = b.alloc('ota_sha256_rounds', struct.pack('<64I', *_ROUNDS), alignment=4)
    block = b.code('ota_sha256_block', [
        'push.w {r4-r11,lr}', 'sub sp,#4', 'str r0,[sp]',
        'add.w r3,r0,#32', 'movs r2,#16',
        'load:', 'ldr r0,[r1],#4', 'rev r0,r0', 'str r0,[r3],#4',
        'subs r2,#1', 'bne load',
        'mov.w lr,#48', 'expand:',
        'ldr r0,[r3,#-60]', 'ror.w r1,r0,#7', 'eor.w r1,r1,r0,ror #18',
        'eor.w r1,r1,r0,lsr #3',
        'ldr r0,[r3,#-8]', 'ror.w r2,r0,#17', 'eor.w r2,r2,r0,ror #19',
        'eor.w r2,r2,r0,lsr #10', 'add r1,r2',
        'ldr r0,[r3,#-28]', 'ldr r2,[r3,#-64]', 'add r1,r0', 'add r1,r2',
        'str r1,[r3],#4', 'subs.w lr,lr,#1', 'bne expand',
        'ldr r3,[sp]', 'ldmia r3,{r4-r11}', 'add.w r12,r3,#32', f'ldr lr,={constants:#x}',
        'round:',
        # r4..r11 hold a..h, then r0=T1 and r1=T2.
        'ror.w r0,r8,#6', 'eor.w r0,r0,r8,ror #11', 'eor.w r0,r0,r8,ror #25',
        'eor.w r1,r9,r10', 'and.w r1,r1,r8', 'eor.w r1,r1,r10', 'add r0,r1', 'add r0,r11',
        'ldr r1,[lr],#4', 'ldr r2,[r12],#4', 'add r0,r1', 'add r0,r2',
        'ror.w r1,r4,#2', 'eor.w r1,r1,r4,ror #13', 'eor.w r1,r1,r4,ror #22',
        'orr.w r2,r4,r5', 'and.w r2,r2,r6', 'and.w r3,r4,r5', 'orrs r2,r3', 'add r1,r2',
        'mov r11,r10', 'mov r10,r9', 'mov r9,r8', 'add.w r8,r7,r0',
        'mov r7,r6', 'mov r6,r5', 'mov r5,r4', 'adds r4,r0,r1',
        'ldr r3,[sp]', 'add.w r3,r3,#288', 'cmp r12,r3', 'bne round',
        'ldr r3,[sp]',
        *[inst for i in range(8) for inst in
          (f'ldr r0,[r3,#{4*i}]', f'add r0,r{4+i}', f'str r0,[r3,#{4*i}]')],
        'add sp,#4', 'pop.w {r4-r11,pc}', '.ltorg',
    ])
    def compress(pointer):
        return ['mov r0,r6', f'mov r1,{pointer}', *call(block, target=target)]
    def clear_tail():
        return ['mov r1,r7', 'movs r0,#0', 'movs r2,#16', 'clear:',
                'str r0,[r1],#4', 'subs r2,#1', 'bne clear']
    clear = b.code('ota_sha256_clear_tail', clear_tail() + ['bx lr'])
    return b.code('ota_sha256', [
        'push.w {r4-r8,lr}', 'mov r4,r0', 'mov r5,r1', 'mov r6,r2',
        'lsl.w r8,r1,#3', 'add.w r7,r6,#288',
        f'ldr r0,={iv:#x}', 'mov r1,r6', 'movs r2,#8', 'seed:',
        'ldr r3,[r0],#4', 'str r3,[r1],#4', 'subs r2,#1', 'bne seed',
        'whole:', 'cmp r5,#64', 'blo tail', *compress('r4'),
        'adds r4,#64', 'subs r5,#64', 'b whole',
        'tail:', *call(clear, target=target), 'movs r0,#0', 'cmp r5,#0', 'beq pad',
        'copy:', 'ldrb r1,[r4,r0]', 'strb r1,[r7,r0]', 'adds r0,#1',
        'cmp r0,r5', 'bne copy',
        'pad:', 'movs r1,#128', 'strb r1,[r7,r5]', 'cmp r5,#56', 'blo length',
        *compress('r7'), *call(clear, target=target),
        'length:', 'rev.w r0,r8', 'str r0,[r7,#60]', *compress('r7'),
        'mov r1,r6', 'movs r2,#8', 'output:', 'ldr r0,[r1]', 'rev r0,r0',
        'str r0,[r1],#4', 'subs r2,#1', 'bne output',
        'mov r0,r6', 'pop.w {r4-r8,pc}', '.ltorg',
    ])
