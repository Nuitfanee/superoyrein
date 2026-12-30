"""Regenerate the position-independent Cortex-M33 bulk mouse worker."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

NATIVE = Path(__file__).resolve().parents[1] / 'superlamzu' / 'native'
SOURCE = NATIVE / 'ota_mouse.c'
EXPORTS = ('ota_command', 'ota_frame', 'ota_take', 'ota_worker')


def image(directory, address, source, exports, flags=()):
    linker = directory / 'mouse.ld'
    linker.write_text(f'SECTIONS {{ . = {address}; .text : {{ *(.text*) *(.rodata*) }} }}',
                      encoding='ascii')
    elf = directory / 'mouse.elf'
    out = directory / 'mouse.bin'
    subprocess.run(['arm-none-eabi-gcc', '-mcpu=cortex-m33', '-mthumb', '-Os',
                    '-ffreestanding', '-fno-builtin', '-nostdlib', '-fpie',
                    '-fvisibility=hidden', '-fno-jump-tables', '-mno-unaligned-access',
                    '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-Wall', '-Werror',
                    *flags, f'-Wl,-T,{linker}', '-o', str(elf), str(source)], check=True)
    subprocess.run(['arm-none-eabi-objcopy', '-O', 'binary', '--only-section=.text',
                    str(elf), str(out)], check=True)
    symbols = {}
    table = subprocess.check_output(['arm-none-eabi-nm', '-n', str(elf)], text=True)
    for line in table.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] in exports:
            symbols[fields[2]] = int(fields[0], 16) - address
    if set(symbols) != set(exports):
        raise RuntimeError('missing bulk worker symbol')
    return out.read_bytes(), symbols


def variant(directory, source=SOURCE, exports=EXPORTS, flags=()):
    blob, symbols = image(directory, 0x10000, source, exports, flags)
    if (blob, symbols) != image(directory, 0x82000, source, exports, flags):
        raise RuntimeError('worker contains an absolute link-time reference')
    return dict(sha256=sha256(blob).hexdigest(), symbols=symbols, text=blob.hex())


def main():
    with tempfile.TemporaryDirectory() as directory:
        for source, exports, flags in ((SOURCE, EXPORTS, ()), (SOURCE, EXPORTS, ('-DPONG_ZERO',)),
                                       (NATIVE / 'h20_relay.c', ('h20_fragment',), ())):
            record = dict(source_sha256=sha256(source.read_text(encoding='ascii').encode()).hexdigest(),
                          **variant(Path(directory), source, exports, flags))
            if flags:
                record['target'] = 'PONG_ZERO'
            output = NATIVE / 'ota_mouse_pong.json' if flags else source.with_suffix('.json')
            output.write_text(json.dumps(record, indent=2) + '\n', encoding='ascii', newline='\n')


if __name__ == '__main__':
    main()
