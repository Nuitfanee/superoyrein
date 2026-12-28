"""PAW3950 CPI encoding and a testable Thumb transaction helper."""


CPI_MIN = 50
CPI_MAX = 30000
CPI_STEP = 50
CPI_REGISTERS = (0x48, 0x49, 0x4A, 0x4B)
CPI_COMMIT_REGISTER = 0x47
PAGE_REGISTER = 0x7F
PAGE_ZERO = 0
PAGE_RECOVERY_ATTEMPTS = 3

OK = 0
INVALID_CPI = 1
PAGE_SELECT_FAILED = 2
DATA_WRITE_FAILED = 3
COMMIT_FAILED = 4
PAGE_RECOVERY_FAILED = 5


def encode_cpi(cpi):
    """Encode a valid native CPI value as the PAW3950 CPI-minus-one code."""
    if isinstance(cpi, bool) or not isinstance(cpi, int):
        raise TypeError("CPI must be an integer")
    if not CPI_MIN <= cpi <= CPI_MAX or cpi % CPI_STEP:
        raise ValueError("CPI must be 50..30000 in 50-CPI steps")
    return cpi // CPI_STEP - 1


def encode_xy(x_cpi, y_cpi):
    """Return X-low, X-high, Y-low, Y-high register values."""
    x_code, y_code = encode_cpi(x_cpi), encode_cpi(y_cpi)
    return (x_code & 0xFF, x_code >> 8, y_code & 0xFF, y_code >> 8)


def apply_lines(spi_write):
    """Build a Thumb helper for an explicitly defined r0/r1 SPI callback.

    The callback receives register/value in r0/r1 and returns nonzero only
    when that write succeeded. This is a test contract, not the PONG ABI.
    """
    if isinstance(spi_write, bool) or not isinstance(spi_write, int) or spi_write < 0:
        raise ValueError("spi_write must be an explicit Thumb callback address")

    def invoke():
        return [f"movw r12,#{(spi_write | 1) & 65535}",
                f"movt r12,#{(spi_write | 1) >> 16}", "blx r12"]

    return (
        [
            "push {r4-r7,lr}", "sub sp,#4",
            "mov r4,r0", "mov r5,r1", "movw r7,#1000", "movs r6,#50",
            "cmp r4,#50", "blo.w invalid",
            "movw r3,#30000", "cmp r4,r3", "bhi.w invalid",
            "movs r2,#0",
            "x_thousands:", "cmp r4,r7", "blo x_fifties",
            "subs r4,r7", "adds r2,#20", "b x_thousands",
            "x_fifties:", "cmp r4,r6", "blo x_done",
            "subs r4,r6", "adds r2,#1", "b x_fifties",
            "x_done:", "cmp r4,#0", "bne.w invalid",
            "subs r2,#1", "mov r4,r2",
            "cmp r5,#50", "blo.w invalid",
            "movw r3,#30000", "cmp r5,r3", "bhi.w invalid",
            "movs r2,#0",
            "y_thousands:", "cmp r5,r7", "blo y_fifties",
            "subs r5,r7", "adds r2,#20", "b y_thousands",
            "y_fifties:", "cmp r5,r6", "blo y_done",
            "subs r5,r6", "adds r2,#1", "b y_fifties",
            "y_done:", "cmp r5,#0", "bne.w invalid",
            "subs r2,#1", "mov r5,r2",
            f"movs r0,#{PAGE_REGISTER}", f"movs r1,#{PAGE_ZERO}",
            *invoke(), "cmp r0,#0", "beq.w page_failed",
            f"movs r0,#{CPI_REGISTERS[0]}", "uxtb r1,r4",
            *invoke(), "cmp r0,#0", "beq.w data_failed",
            f"movs r0,#{CPI_REGISTERS[1]}", "lsrs r1,r4,#8",
            *invoke(), "cmp r0,#0", "beq.w data_failed",
            f"movs r0,#{CPI_REGISTERS[2]}", "uxtb r1,r5",
            *invoke(), "cmp r0,#0", "beq.w data_failed",
            f"movs r0,#{CPI_REGISTERS[3]}", "lsrs r1,r5,#8",
            *invoke(), "cmp r0,#0", "beq.w data_failed",
            f"movs r0,#{CPI_COMMIT_REGISTER}", "movs r1,#1",
            *invoke(), "cmp r0,#0", "beq.w commit_failed",
            f"movs r0,#{OK}", "b.w done",
            "invalid:", f"movs r0,#{INVALID_CPI}", "b.w done",
            "page_failed:", f"movs r7,#{PAGE_SELECT_FAILED}", "b.w recover_page",
            "data_failed:", f"movs r7,#{DATA_WRITE_FAILED}", "b.w recover_page",
            "commit_failed:", f"movs r7,#{COMMIT_FAILED}",
            "recover_page:", f"movs r6,#{PAGE_RECOVERY_ATTEMPTS}",
            "retry_page:", f"movs r0,#{PAGE_REGISTER}", f"movs r1,#{PAGE_ZERO}",
            *invoke(), "cmp r0,#0", "bne.w page_recovered",
            "subs r6,#1", "bne.w retry_page",
            f"movs r0,#{PAGE_RECOVERY_FAILED}", "b.w done",
            "page_recovered:", "mov r0,r7",
            "done:", "add sp,#4", "pop {r4-r7,pc}",
        ]
    )
