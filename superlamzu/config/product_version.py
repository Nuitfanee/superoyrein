"""Read-only SUPER product version in the existing SLZ1 report buffer (r4)."""

from superlamzu.builds.releases import SUPER_VERSION


def version_bytes():
    return bytes(map(int, SUPER_VERSION.removeprefix('v').split('.')))


def reply_lines():
    major, minor, patch = version_bytes()
    return [
        f'movs r0,#{major}', 'strb r0,[r4,#8]',
        f'movs r0,#{minor}', 'strb r0,[r4,#9]',
        f'movs r0,#{patch}', 'strb r0,[r4,#10]',
        'movs r0,#5', 'strb r0,[r4,#3]',
    ]
