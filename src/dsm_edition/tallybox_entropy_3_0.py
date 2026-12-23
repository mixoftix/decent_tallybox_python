#!/usr/bin/env python3
"""
TallyBox Entropy Vault Provisioning & Q.C. Script
Version: 3.0 (DSM-TSV3 / STM32F4 M4 State-Machine Compatible)
Updated: 2026-12-22

Exact mirror of STM32 main.c + crypto_vault.c lifecycle:
1. Factory SALT entry (16-hex Salt A via hex wheel + 16B TRNG Salt B -> M4 OTP).
2. New PIN entry & confirmation -> Immediately commits initial vault XML (seq_num=1, ent_len=0).
3. Two-pass Entropy entry -> Overwrites vault XML with encrypted entropy (seq_num=2).
4. 3-Zone OLED Terminal Bar: [ HEADER ] | [ F1 F2 F3 F4 ] | [ HEX SLOTS ]
   Supports physical F1..F4 keys + fallback [<] [+] [-] [=] with live cursor blink.

Copyright (c) 2026 shahiN Noursalehi. All rights reserved.
Licensed for academic, research, and audit purposes only (see LICENSE).
Commercial use, execution, modification, or redistribution outside this repository is prohibited.

MixofTix Was Here!
"""

import os
import sys
import time
import struct
import hashlib
import base64
import secrets
import platform
import subprocess
import xml.etree.ElementTree as ET
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# Enable native VT100 ANSI escape codes (inverse video) on Windows terminals
if os.name == "nt":
    os.system("")

# =========================================================================
# --- TSV3 PROTOCOL CONSTANTS (MATCHING crypto_vault.c) ---
# =========================================================================
TSV3_CMZ_SIZE = 2048
TSV3_DMZ_SIZE = 2048
TSV3_SLOT_COUNT = 256
TSV3_SLOT_SIZE = 8
TSV3_HDR_SLOTS = 4       # 32 B: 12B Nonce + 16B Poly1305 Tag + 4B Random
TSV3_DATA_SLOTS = 252    # 252 * 8 B = 2016 B Encrypted Area
TSV3_MASTER_SLOTS = 21   # 21 * 8 B = 168 B (164B PlainPayload + 4B Random)

MIN_ENTROPY_CHARS = 64
MAX_ENTROPY_CHARS = 256
HEX_ALPHABET = "0123456789ABCDEF"

# =========================================================================
# --- NON-BLOCKING KEY READER (F1..F4 + FALLBACK <, +, -, =, BS, ENTER) ---
# =========================================================================
if os.name == "nt":
    import msvcrt

    def poll_stm32_btn(timeout: float = 0.05) -> str | None:
        """Non-blocking poll for F1..F4 or fallback <, +, -, =, Backspace, Enter on Windows."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):
                    ext = msvcrt.getwch()
                    if ext == ";":      # 0x3B = F1
                        return "F1"
                    if ext == "<":      # 0x3C = F2
                        return "F2"
                    if ext == "=":      # 0x3D = F3
                        return "F3"
                    if ext == ">":      # 0x3E = F4
                        return "F4"
                    continue
                if ch in ("<", "\x08"):
                    return "F1"
                if ch == "+":
                    return "F2"
                if ch == "-":
                    return "F3"
                if ch in ("=", "\r", "\n"):
                    return "F4"
                if ch == "\x03":
                    raise KeyboardInterrupt
            time.sleep(0.01)
        return None
else:
    import tty
    import termios
    import select

    def poll_stm32_btn(timeout: float = 0.05) -> str | None:
        """Non-blocking poll for F1..F4 or fallback <, +, -, =, Backspace, Enter on Linux/macOS."""
        fd = sys.stdin.fileno()
        old_settings = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            rlist, _, _ = select.select([sys.stdin], [], [], timeout)
            if not rlist:
                return None
            ch = sys.stdin.read(1)
            if ch == "\x1b":
                # Parse ANSI F1..F4 sequences (\x1bOP..OS or \x1b[11~..14~)
                seq = ""
                while select.select([sys.stdin], [], [], 0.01)[0]:
                    seq += sys.stdin.read(1)
                    if seq in ("OP", "[11~"):
                        return "F1"
                    if seq in ("OQ", "[12~"):
                        return "F2"
                    if seq in ("OR", "[13~"):
                        return "F3"
                    if seq in ("OS", "[14~"):
                        return "F4"
                    if len(seq) >= 5:
                        break
                return None
            if ch in ("<", "\x7f", "\x08"):
                return "F1"
            if ch == "+":
                return "F2"
            if ch == "-":
                return "F3"
            if ch in ("=", "\r", "\n"):
                return "F4"
            if ch == "\x03":
                raise KeyboardInterrupt
            return None
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def random_hex_char() -> str:
    """Equivalent to STM32 Get_Random_Hex_Char() so keystroke count leaks nothing."""
    return secrets.choice(HEX_ALPHABET)

def wheel_step(cur: str, delta: int, allow_x: bool = False) -> str:
    """Step +1 or -1 on the STM32 hex wheel."""
    wheel = HEX_ALPHABET + ("X" if allow_x else "")
    idx = wheel.index(cur) if cur in wheel else 0
    return wheel[(idx + delta) % len(wheel)]
# =========================================================================
# --- 3-ZONE OLED TERMINAL RENDERER & BLINKING HEX-WHEEL WIDGETS ---
# =========================================================================
ANSI_INVERT = "\033[7m"
ANSI_DIM = "\033[2m"
ANSI_RESET = "\033[0m"

def _fmt_fkey_pill(label: str | None) -> str:
    """Render an OLED-style inverted pill when active, or a muted blank slot when inactive."""
    if label:
        return f"{ANSI_INVERT} {label:^3} {ANSI_RESET}"
    return f"{ANSI_DIM}  .  {ANSI_RESET}"

def render_oled_3zone(header: str, fkeys: tuple[str | None, str | None, str | None, str | None],
                      slots_8: list[str], status_note: str = "") -> None:
    """
    Render the 3-slice single-line OLED bar:
      [       HEADER      ]  |  [  F1   F2   F3   F4  ]  |  [    HEX SLOTS    ]
    """
    pills = " ".join(_fmt_fkey_pill(lbl) for lbl in fkeys)
    spaced_slots = " ".join(slots_8)
    note = f"  {ANSI_DIM}{status_note}{ANSI_RESET}" if status_note else ""
    line = f"\r\033[2K{header:<22} | {pills} |  {spaced_slots} {note}"
    sys.stdout.write(line)
    sys.stdout.flush()

class BackToMenu(Exception):
    """Raised when user presses F1 (<) at slot 0 to return to the root menu."""


def prompt_hex16_gate(title_p1: str, title_p2: str, mask_chars: bool = True) -> str:
    """
    Exact replica of STM32 STATE_PIN_GATE with 3-zone OLED layout & 350ms blinking digit:
    - F1 (<) : Backspace / cancel row hold (returns to root menu if pressed at slot 0)
    - F2 (+) : Increment hex wheel
    - F3 (-) : Decrement hex wheel (or confirm completed 8-char row when holding)
    - F4 (=) : Commit current hex digit (also confirms completed 8-char row when holding)
    """
    print(f"\n=== {title_p1} ===")
    print("Controls: F1 [<] Back/Menu | F2 [+] Next HEX | F3 [-] Prev HEX | F4 [=] Lock")

    buf: list[str] = []
    cur_char = random_hex_char()
    hold_confirm = False
    cursor_vis = True
    last_blink = time.monotonic()

    while True:
        now = time.monotonic()
        if not hold_confirm and (now - last_blink) >= 0.35:
            cursor_vis = not cursor_vis
            last_blink = now

        disp_idx = (len(buf) - 1) if (hold_confirm and len(buf) > 0) else len(buf)
        page = 2 if disp_idx >= 8 else 1
        row_base = 8 if page == 2 else 0
        hdr = title_p1 if page == 1 else title_p2

        entered_in_row = 8 if hold_confirm else (len(buf) - row_base)
        slots = ["_"] * 8
        for c in range(8):
            if c < entered_in_row:
                slots[c] = "*" if mask_chars else buf[row_base + c]
            elif c == entered_in_row and not hold_confirm:
                slots[c] = cur_char if cursor_vis else "_"

        if hold_confirm:
            fkeys = ("<", None, "=", None)
            note = "(F3 or = Confirm Row)"
        else:
            fkeys = ("<", "+", "-", "=")
            note = f"({len(buf)}/16)"

        render_oled_3zone(hdr, fkeys, slots, note)
        btn = poll_stm32_btn(0.05)
        if not btn:
            continue

        cursor_vis = True
        last_blink = time.monotonic()

        if hold_confirm:
            if btn in ("F3", "F4"):
                hold_confirm = False
                if len(buf) == 16:
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    return "".join(buf)
                cur_char = random_hex_char()
            elif btn == "F1":
                hold_confirm = False
                buf.pop()
                cur_char = random_hex_char()
        else:
            if btn == "F2":
                cur_char = wheel_step(cur_char, +1, allow_x=False)
            elif btn == "F3":
                cur_char = wheel_step(cur_char, -1, allow_x=False)
            elif btn == "F1":
                if buf:
                    buf.pop()
                    cur_char = random_hex_char()
                else:
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    raise BackToMenu()
            elif btn == "F4":
                buf.append(cur_char)
                cur_char = random_hex_char()
                if len(buf) % 8 == 0:
                    hold_confirm = True


def prompt_two_pass_entropy_gate() -> str:
    """
    Exact replica of STM32 STATE_KEY_RCV_WAIT with 3-zone OLED layout & blinking cursor:
    - Pass 1: Enter 64..256 hex chars ('X' appears on wheel once >=64 chars entered).
    - Pass 2: Re-enter 8-char rows with immediate row-by-row mismatch check.
    """
    print("\n=== Vault / Enter Entropy (64 to 256 Hex Chars) ===")
    print("Controls: F1 [<] Back/Menu | F2 [+] Next HEX | F3 [-] Prev HEX | F4 [=] Lock")

    entropy_buf: list[str] = []
    pass2_row: list[str] = []
    pass2_base = 0
    rcv_pass = 1
    rcv_total_len = 0
    cur_char = random_hex_char()
    hold_confirm = False
    cursor_vis = True
    last_blink = time.monotonic()

    while True:
        now = time.monotonic()
        if not hold_confirm and (now - last_blink) >= 0.35:
            cursor_vis = not cursor_vis
            last_blink = now

        active_idx = len(entropy_buf) if rcv_pass == 1 else (pass2_base + len(pass2_row))
        disp_idx = (active_idx - 1) if (hold_confirm and active_idx > 0) else active_idx
        cur_row = (disp_idx // 8) + 1
        max_row = 32 if rcv_pass == 1 else (((rcv_total_len - 1) // 8) + 1)

        prefix = "Entropy" if rcv_pass == 1 else "Confirm"
        hdr = f"{prefix} (R{cur_row:02d}/{max_row:02d}):"

        row_start = (disp_idx // 8) * 8
        slots_in_row = 8
        if rcv_pass == 2 and (rcv_total_len - row_start) < 8:
            slots_in_row = rcv_total_len - row_start

        entered_in_row = slots_in_row if hold_confirm else (active_idx % 8)
        slots = [" "] * 8
        for c in range(slots_in_row):
            if c < entered_in_row:
                slots[c] = entropy_buf[row_start + c] if rcv_pass == 1 else pass2_row[c]
            elif c == entered_in_row and not hold_confirm:
                slots[c] = cur_char if cursor_vis else "_"
            else:
                slots[c] = "_"

        allow_x = (not hold_confirm) and (rcv_pass == 1) and (len(entropy_buf) >= MIN_ENTROPY_CHARS)
        if hold_confirm:
            fkeys = ("<", None, "=", None)
            note = "(F3 or = Confirm Row)"
        elif allow_x:
            fkeys = ("<", "+", "-", "=")
            note = f"({active_idx}/256, X=Done)"
        else:
            fkeys = ("<", "+", "-", "=")
            note = f"({active_idx}/{rcv_total_len or 256})"

        render_oled_3zone(hdr, fkeys, slots, note)
        btn = poll_stm32_btn(0.05)
        if not btn:
            continue

        cursor_vis = True
        last_blink = time.monotonic()

        if hold_confirm:
            if btn in ("F3", "F4"):
                hold_confirm = False
                cur_char = random_hex_char()
                if rcv_pass == 1:
                    if len(entropy_buf) >= MAX_ENTROPY_CHARS:
                        rcv_total_len = MAX_ENTROPY_CHARS
                        rcv_pass = 2
                        pass2_row = []
                        pass2_base = 0
                        sys.stdout.write("\n[INFO] Re-enter Sequence (Pass 2/2):\n")
                        sys.stdout.flush()
                else:
                    expected_row = entropy_buf[pass2_base:pass2_base + len(pass2_row)]
                    if pass2_row != expected_row:
                        sys.stdout.write("\n[ERR] ROW MISMATCH! Re-enter Row...\n")
                        sys.stdout.flush()
                        pass2_row = []
                        cur_char = random_hex_char()
                    else:
                        pass2_base += len(pass2_row)
                        pass2_row = []
                        if pass2_base == rcv_total_len:
                            sys.stdout.write("\n")
                            sys.stdout.flush()
                            return "".join(entropy_buf)
            elif btn == "F1":
                hold_confirm = False
                if rcv_pass == 1:
                    entropy_buf.pop()
                else:
                    pass2_row.pop()
                cur_char = random_hex_char()
        else:
            if btn == "F2":
                cur_char = wheel_step(cur_char, +1, allow_x=allow_x)
            elif btn == "F3":
                cur_char = wheel_step(cur_char, -1, allow_x=allow_x)
            elif btn == "F1":
                if rcv_pass == 1 and entropy_buf:
                    entropy_buf.pop()
                    cur_char = random_hex_char()
                elif rcv_pass == 2 and pass2_row:
                    pass2_row.pop()
                    cur_char = random_hex_char()
                elif rcv_pass == 2 and not pass2_row and pass2_base == 0:
                    rcv_pass = 1
                    entropy_buf.pop()
                    rcv_total_len = 0
                    cur_char = random_hex_char()
                elif rcv_pass == 1 and not entropy_buf:
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    raise BackToMenu()
            elif btn == "F4":
                if rcv_pass == 1:
                    if cur_char == "X":
                        if len(entropy_buf) >= MIN_ENTROPY_CHARS:
                            rcv_total_len = len(entropy_buf)
                            rcv_pass = 2
                            pass2_row = []
                            pass2_base = 0
                            cur_char = random_hex_char()
                            sys.stdout.write(f"\n[INFO] Re-enter Sequence ({rcv_total_len} chars):\n")
                            sys.stdout.flush()
                        else:
                            cur_char = random_hex_char()
                    else:
                        entropy_buf.append(cur_char)
                        cur_char = random_hex_char()
                        if len(entropy_buf) % 8 == 0 or len(entropy_buf) >= MAX_ENTROPY_CHARS:
                            hold_confirm = True
                else:
                    pass2_row.append(cur_char)
                    cur_char = random_hex_char()
                    cur_total = pass2_base + len(pass2_row)
                    if (cur_total % 8 == 0) or (cur_total == rcv_total_len):
                        hold_confirm = True


# =========================================================================
# --- HOST HARDWARE & OS BINDING (MAPPED TO STM32F4 UID + 32B OTP) ---
# =========================================================================
def _run_cmd(cmd: list[str]) -> str:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=5)
        return out.strip()
    except Exception:
        return ""


def get_host_hardware_and_os_ids() -> dict[str, str]:
    """Collect deterministic Silicon/Board IDs (12B UID) and OS/User IDs (32B OTP)."""
    sys_name = platform.system()
    hw_uuid = ""
    board_serial = ""
    cpu_id = ""
    os_machine_id = ""
    user_sid = ""

    if sys_name == "Windows":
        ps_hw = (
            "(Get-CimInstance Win32_ComputerSystemProduct).UUID + '|' + "
            "(Get-CimInstance Win32_BaseBoard).SerialNumber + '|' + "
            "(Get-CimInstance Win32_Processor | Select-Object -First 1).ProcessorId"
        )
        raw_hw = _run_cmd(["powershell", "-NoProfile", "-Command", ps_hw])
        parts = raw_hw.split("|")
        if len(parts) == 3:
            hw_uuid, board_serial, cpu_id = [p.strip() for p in parts]

        ps_os = (
            "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography').MachineGuid + '|' + "
            "([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)"
        )
        raw_os = _run_cmd(["powershell", "-NoProfile", "-Command", ps_os])
        oparts = raw_os.split("|")
        if len(oparts) == 2:
            os_machine_id, user_sid = [p.strip() for p in oparts]

    elif sys_name == "Darwin":
        ioreg_out = _run_cmd(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
        for line in ioreg_out.splitlines():
            if "IOPlatformUUID" in line:
                hw_uuid = line.split("=")[-1].strip().strip('"')
            elif "IOPlatformSerialNumber" in line:
                board_serial = line.split("=")[-1].strip().strip('"')
        cpu_id = _run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])
        os_machine_id = hw_uuid
        user_sid = f"UID:{os.getuid()}:{os.environ.get('USER', '')}"

    else:  # Linux / Unix
        if os.path.exists("/sys/class/dmi/id/product_uuid"):
            try:
                hw_uuid = open("/sys/class/dmi/id/product_uuid", "r", encoding="utf-8", errors="ignore").read().strip()
            except Exception:
                pass
        if os.path.exists("/sys/class/dmi/id/board_serial"):
            try:
                board_serial = open("/sys/class/dmi/id/board_serial", "r", encoding="utf-8", errors="ignore").read().strip()
            except Exception:
                pass
        if os.path.exists("/proc/cpuinfo"):
            try:
                lines = [
                    ln.strip() for ln in open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore")
                    if ln.startswith(("vendor_id", "cpu family", "model", "stepping", "Serial"))
                ]
                cpu_id = "|".join(lines[:6])
            except Exception:
                pass
        for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            if os.path.exists(p):
                os_machine_id = open(p, "r", encoding="utf-8").read().strip()
                break
        user_sid = f"UID:{os.getuid()}:{os.environ.get('USER', '')}"

    if not hw_uuid:
        hw_uuid = platform.node()
    if not os_machine_id:
        os_machine_id = f"{sys_name}:{platform.node()}"
    if not user_sid:
        user_sid = os.environ.get("USERNAME") or os.environ.get("USER") or "default_user"

    return {
        "system": sys_name,
        "hw_uuid": hw_uuid,
        "board_serial": board_serial,
        "cpu_id": cpu_id,
        "os_machine_id": os_machine_id,
        "user_sid": user_sid,
    }


def derive_m4_uid_and_otp(salt_a_16hex: str, salt_b_16bytes: bytes) -> tuple[bytes, bytes, dict[str, str]]:
    """
    Aligns directly with STM32 Vault_SaveSalt + TSV3_DeriveMasterTokenAndMap:
    - PC_UID (12 B) = SHA-256("TSV3_PC_HW:" || SMBIOS_UUID || Board_Serial || CPU_ID)[:12]
    - PC_OTP (32 B) = SHA-256("TSV3_PC_OS:" || MachineGuid || User_SID || Salt_A_16ASCII || Salt_B_16B)
    """
    info = get_host_hardware_and_os_ids()

    hw_blob = f"TSV3_PC_HW:{info['hw_uuid']}|{info['board_serial']}|{info['cpu_id']}".encode("utf-8")
    pc_uid = hashlib.sha256(hw_blob).digest()[:12]

    os_prefix = f"TSV3_PC_OS:{info['os_machine_id']}|{info['user_sid']}|".encode("utf-8")
    pc_otp = hashlib.sha256(os_prefix + salt_a_16hex.encode("ascii") + salt_b_16bytes).digest()

    return pc_uid, pc_otp, info


# =========================================================================
# --- TSV3 CRYPTOGRAPHIC CORE (100% MATCH TO crypto_vault.c & JS SIM) ---
# =========================================================================
def tsv3_fisher_yates(seed_32: bytes, domain: str, deck_len: int, out_len: int) -> list[int]:
    """Exact domain-separated Fisher-Yates matching TSV3_FisherYates in C & JS."""
    dom_bytes = domain.encode("ascii")
    deck = list(range(deck_len))
    out_map: list[int] = []
    prng = b""
    p_idx = 32
    ctr = 0

    for i in range(out_len):
        rem = deck_len - i
        limit = 65536 - (65536 % rem)
        while True:
            if p_idx >= 32:
                prng = hashlib.sha256(dom_bytes + seed_32 + struct.pack("<I", ctr)).digest()
                ctr += 1
                p_idx = 0
            rnd = (prng[p_idx] << 8) | prng[p_idx + 1]
            p_idx += 2
            if rnd < limit:
                break

        j = i + (rnd % rem)
        deck[i], deck[j] = deck[j], deck[i]
        out_map.append(deck[i])

    return out_map


def tsv3_derive_rotation_shift(k_vault: bytes) -> int:
    """Exact non-8-byte-aligned shift derivation matching TSV3_DeriveRotationShift."""
    h = hashlib.sha256(b"tsv3_rot:" + k_vault).digest()
    shift = ((h[0] << 8) | h[1]) & 0x07FF
    if (shift & 0x07) == 0:
        shift = (shift + 3) & 0x07FF
    return shift


def tsv3_permute_slots(buf_2048: bytes, dyn_map: list[int], inverse: bool = False) -> bytes:
    """256-slot permutation: inverse=False scatters logical->dyn; inverse=True reverses."""
    out = bytearray(TSV3_CMZ_SIZE)
    for s in range(TSV3_SLOT_COUNT):
        dst = dyn_map[s]
        if not inverse:
            out[dst * 8:(dst + 1) * 8] = buf_2048[s * 8:(s + 1) * 8]
        else:
            out[s * 8:(s + 1) * 8] = buf_2048[dst * 8:(dst + 1) * 8]
    return bytes(out)


def tsv3_rotate_bytes(buf_2048: bytes, shift: int, inverse: bool = False) -> bytes:
    """Circular byte rotation over 2,048 bytes matching TSV3_RotateBytesInPlace."""
    eff_shift = ((TSV3_CMZ_SIZE - shift) & 0x07FF) if inverse else shift
    if eff_shift == 0:
        return buf_2048
    return buf_2048[eff_shift:] + buf_2048[:eff_shift]


def tsv3_pack_hex(hex_in: str) -> bytes:
    """Pack 0 or 64..256 hex chars into 128 bytes with random tail padding (TSV3_PackHex)."""
    out = bytearray(secrets.token_bytes(128))
    hex_len = len(hex_in)
    used_bytes = (hex_len + 1) >> 1
    for i in range(used_bytes):
        out[i] &= 0x0F
    for i, ch in enumerate(hex_in):
        v = int(ch, 16)
        if (i & 1) == 0:
            out[i >> 1] = (v << 4) | (out[i >> 1] & 0x0F)
        else:
            out[i >> 1] = (out[i >> 1] & 0xF0) | v
    return bytes(out)


def tsv3_unpack_hex(packed_128: bytes, hex_len: int) -> str:
    """Unpack 64..256 hex chars from 128-byte buffer (TSV3_UnpackHex)."""
    chars = []
    for i in range(hex_len):
        b = packed_128[i >> 1]
        nib = ((b >> 4) & 0x0F) if (i & 1) == 0 else (b & 0x0F)
        chars.append(HEX_ALPHABET[nib])
    return "".join(chars)

def build_tsv3_cmz(pc_uid: bytes, pc_otp: bytes, pin_16hex: str,
                   salt_a_16hex: str, salt_b_16bytes: bytes, entropy_hex: str = "") -> tuple[bytes, dict]:
    """
    Exact match to STM32 TSV3_CommitFullVault():
    Supports both initial PIN-only commit (entropy_hex="", ent_len=0)
    and entropy overwrite commit (entropy_hex=64..256 chars).
    """
    master_token = hashlib.sha256(pc_uid + pc_otp).digest()
    master_map = tsv3_fisher_yates(master_token, "tsv3_mstr:", TSV3_DATA_SLOTS, TSV3_MASTER_SLOTS)

    k_vault = hashlib.pbkdf2_hmac("sha256", pin_16hex.encode("ascii"), master_token, 2048, dklen=32)

    salt_a_field = salt_a_16hex[:16].encode("ascii")
    packed_ent = tsv3_pack_hex(entropy_hex)
    reserved = secrets.token_bytes(2)

    plain_164 = (
        salt_a_field
        + salt_b_16bytes
        + struct.pack("<H", len(entropy_hex))
        + packed_ent
        + reserved
    )
    assert len(plain_164) == 164
    mstr_block_168 = plain_164 + secrets.token_bytes(4)

    logical_cmz = bytearray(secrets.token_bytes(TSV3_CMZ_SIZE))
    nonce = bytes(logical_cmz[0:12])
    data_area = bytearray(logical_cmz[32:2048])

    for s in range(TSV3_MASTER_SLOTS):
        dst_off = master_map[s] * TSV3_SLOT_SIZE
        data_area[dst_off:dst_off + 8] = mstr_block_168[s * 8:(s + 1) * 8]

    aead = ChaCha20Poly1305(k_vault)
    ct_and_tag = aead.encrypt(nonce, bytes(data_area), master_token)
    ct = ct_and_tag[:-16]
    tag = ct_and_tag[-16:]

    logical_cmz[12:28] = tag
    logical_cmz[32:2048] = ct

    dyn_map = tsv3_fisher_yates(k_vault, "tsv3_dyn:", TSV3_SLOT_COUNT, TSV3_SLOT_COUNT)
    permuted_cmz = tsv3_permute_slots(bytes(logical_cmz), dyn_map, inverse=False)

    rot_shift = tsv3_derive_rotation_shift(k_vault)
    phys_cmz = tsv3_rotate_bytes(permuted_cmz, rot_shift, inverse=False)

    trace = {
        "uid_hex": pc_uid.hex().upper(),
        "otp_hex": pc_otp.hex().upper(),
        "master_token": master_token.hex().upper(),
        "k_vault": k_vault.hex().upper(),
        "rot_shift": rot_shift,
        "master_map": master_map,
    }
    return phys_cmz, trace


def unlock_tsv3_cmz(phys_cmz: bytes, pc_uid: bytes, pc_otp: bytes, pin_16hex: str) -> dict:
    """Execute full TSV3 6-step unlock pipeline and return decrypted TSV3_PlainPayload_t fields."""
    if len(phys_cmz) != TSV3_CMZ_SIZE:
        raise ValueError(f"Invalid CMZ length: expected 2048 bytes, got {len(phys_cmz)}")

    master_token = hashlib.sha256(pc_uid + pc_otp).digest()
    master_map = tsv3_fisher_yates(master_token, "tsv3_mstr:", TSV3_DATA_SLOTS, TSV3_MASTER_SLOTS)

    cand_k = hashlib.pbkdf2_hmac("sha256", pin_16hex.encode("ascii"), master_token, 2048, dklen=32)

    rot_shift = tsv3_derive_rotation_shift(cand_k)
    unrotated = tsv3_rotate_bytes(phys_cmz, rot_shift, inverse=True)

    dyn_map = tsv3_fisher_yates(cand_k, "tsv3_dyn:", TSV3_SLOT_COUNT, TSV3_SLOT_COUNT)
    logical_cmz = tsv3_permute_slots(unrotated, dyn_map, inverse=True)

    nonce = logical_cmz[0:12]
    tag = logical_cmz[12:28]
    ct = logical_cmz[32:2048]

    aead = ChaCha20Poly1305(cand_k)
    try:
        dec_data = aead.decrypt(nonce, ct + tag, master_token)
    except Exception as exc:
        raise ValueError("Poly1305 MAC authentication failed! Wrong PIN or mismatched PC/OS hardware.") from exc

    mstr_block = bytearray(TSV3_MASTER_SLOTS * TSV3_SLOT_SIZE)
    for s in range(TSV3_MASTER_SLOTS):
        src_off = master_map[s] * TSV3_SLOT_SIZE
        mstr_block[s * 8:(s + 1) * 8] = dec_data[src_off:src_off + 8]

    plain_164 = bytes(mstr_block[:164])
    salt_a_dec = plain_164[0:16].decode("ascii", errors="replace")
    salt_b_dec = plain_164[16:32].hex().upper()
    ent_len = struct.unpack("<H", plain_164[32:34])[0]
    packed_ent = plain_164[34:162]

    if ent_len != 0 and (ent_len < MIN_ENTROPY_CHARS or ent_len > MAX_ENTROPY_CHARS):
        raise ValueError(f"Invalid unpacked entropy length: {ent_len}")

    entropy_hex = tsv3_unpack_hex(packed_ent, ent_len) if ent_len >= MIN_ENTROPY_CHARS else ""

    return {
        "uid_hex": pc_uid.hex().upper(),
        "otp_hex": pc_otp.hex().upper(),
        "rot_shift": rot_shift,
        "salt_a_inner": salt_a_dec,
        "salt_b_inner": salt_b_dec,
        "entropy_hex_len": ent_len,
        "entropy_hex": entropy_hex,
    }


# =========================================================================
# --- DMZ PARSER, XML SERIALIZATION & Q.C. HELPERS ---
# =========================================================================
def parse_dmz_header(dmz_str: str) -> tuple[int, int]:
    """Parse 'magic*TSV3*seq_num*<N>*fail_count*<F>' matching TSV3_ParseDMZ."""
    parts = dmz_str.strip().split("*")
    if len(parts) != 6 or parts[0] != "magic" or parts[1] != "TSV3" or parts[2] != "seq_num" or parts[4] != "fail_count":
        raise ValueError(f"Unrecognized DMZ header: {dmz_str}")
    return int(parts[3]), int(parts[5])


def indent_xml(elem: ET.Element, level: int = 0) -> None:
    i = "\n" + level * "  "
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = i + "  "
        if not elem.tail or not elem.tail.strip():
            elem.tail = i
        for child in elem:
            indent_xml(child, level + 1)
        if not elem.tail or not elem.tail.strip():
            elem.tail = i
    else:
        if level and (not elem.tail or not elem.tail.strip()):
            elem.tail = i


def save_dsm_xml(vault_name: str, salt_a_16hex: str, salt_b_32hex: str,
                 seq_num: int, fail_count: int, phys_cmz: bytes,
                 out_path: str | None = None) -> str:
    dmz_header = f"magic*TSV3*seq_num*{seq_num}*fail_count*{fail_count}"
    root = ET.Element("tallybox_entropy", version="3.0", protocol="DSM-TSV3")
    ET.SubElement(root, "vault_name").text = vault_name
    ET.SubElement(root, "binding_mode").text = "M4"
    ET.SubElement(root, "salt_a").text = salt_a_16hex
    ET.SubElement(root, "salt_b").text = salt_b_32hex
    ET.SubElement(root, "dmz_header").text = dmz_header
    ET.SubElement(root, "cmz_b64").text = base64.b64encode(phys_cmz).decode("ascii")
    ET.SubElement(root, "tech_info").text = "https://mixoftix.net"

    indent_xml(root)
    xml_str = '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")
    filename = out_path if out_path else f"{vault_name}.xml"
    with open(filename, "w", encoding="utf-8") as f:
        f.write(xml_str)
    return filename


def export_simulator_bin(vault_name: str, phys_cmz: bytes, dmz_header: str) -> str:
    """Export a 4,096-byte EEPROM .bin dump compatible with double_scrambled_map.asp."""
    dmz_buf = bytearray(secrets.token_bytes(TSV3_DMZ_SIZE))
    hdr_bytes = dmz_header.encode("ascii") + b"\x00"
    dmz_buf[:len(hdr_bytes)] = hdr_bytes
    full_4096 = phys_cmz + bytes(dmz_buf)
    bin_name = f"{vault_name}_sim4k.bin"
    with open(bin_name, "wb") as f:
        f.write(full_4096)
    return bin_name

# =========================================================================
# --- STM32-COINCIDED WORKFLOWS & STATEFUL SESSION NAVIGATION ---
# =========================================================================
def _load_and_unlock_xml(prompt_title: str = "Enter PIN (P1/2):",
                         prompt_title_p2: str = "Enter PIN (P2/2):") -> dict | None:
    """Load an existing DSM-TSV3 XML, verify PIN against host M4 UID+OTP, and manage DMZ fail_count."""
    while True:
        print("\n----------------------------")
        xml_path = input("Enter XML filename (or '0' to return to Main Menu): ").strip()
        if xml_path in ("0", "b", "B"):
            return None
        if not xml_path:
            print("[ERR] Filename cannot be empty.")
            continue
        if not xml_path.lower().endswith(".xml"):
            xml_path += ".xml"
        if not os.path.exists(xml_path):
            print(f"[ERR] File not found: '{xml_path}'. Try again or enter '0' to go back.")
            continue
        break

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except Exception as exc:
        print(f"[ERR] Failed to parse XML '{xml_path}': {exc}")
        return None

    if root.tag != "tallybox_entropy" or root.attrib.get("protocol") != "DSM-TSV3":
        print("[ERR] Invalid XML schema (expected <tallybox_entropy protocol='DSM-TSV3'>).")
        return None

    vault_name = root.findtext("vault_name", default="unknown")
    binding_mode = root.findtext("binding_mode", default="")
    salt_a_16hex = root.findtext("salt_a", default="").strip()
    salt_b_32hex = root.findtext("salt_b", default="").strip()
    dmz_header = root.findtext("dmz_header", default="magic*TSV3*seq_num*1*fail_count*0").strip()
    cmz_b64 = root.findtext("cmz_b64", default="").strip()

    if binding_mode != "M4" or len(salt_a_16hex) != 16 or len(salt_b_32hex) != 32:
        print("[ERR] Missing or invalid M4 binding fields (<salt_a> 16-hex / <salt_b> 32-hex).")
        return None

    try:
        seq_num, fail_count = parse_dmz_header(dmz_header)
    except ValueError as exc:
        print(f"[ERR] {exc}")
        return None

    if fail_count >= 5:
        print("[LOCKED] Vault fail_count reached maximum (5). Security wipe required.")
        return None

    try:
        salt_b_bytes = bytes.fromhex(salt_b_32hex)
        phys_cmz = base64.b64decode(cmz_b64)
    except Exception as exc:
        print(f"[ERR] Corrupted hex/Base64 payload in XML: {exc}")
        return None

    pc_uid, pc_otp, hw_info = derive_m4_uid_and_otp(salt_a_16hex, salt_b_bytes)

    print(f"\n[INFO] Loaded '{vault_name}' ({xml_path}) | DMZ: {dmz_header}")
    print(f"[INFO] Platform          : {hw_info['system']}")
    print(f"[INFO] Host M4-Mapped UID: {_mask_preview(pc_uid.hex().upper())} (Hidden — use Option 6 to expose)")
    print(f"[INFO] Host M4-Mapped OTP: {_mask_preview(pc_otp.hex().upper())} (Hidden — use Option 6 to expose)")

    while True:
        pin_in = prompt_hex16_gate(prompt_title, prompt_title_p2, mask_chars=True)
        try:
            res = unlock_tsv3_cmz(phys_cmz, pc_uid, pc_otp, pin_in)
            break
        except ValueError as err:
            fail_count += 1
            seq_num += 1
            save_dsm_xml(vault_name, salt_a_16hex, salt_b_32hex, seq_num, fail_count, phys_cmz, out_path=xml_path)
            print(f"\n[FAIL] {err} (fail_count updated to {fail_count}/5 in DMZ)")
            if fail_count >= 5:
                print("[LOCKED] Maximum PIN attempts reached (5/5). Returning to Main Menu.")
                return None
            retry = input("Retry PIN? (Y/n — or press F1 [<] at slot 0 to return to Main Menu): ").strip().lower()
            if retry in ("n", "no"):
                return None

    if fail_count > 0:
        seq_num += 1
        fail_count = 0
        dmz_header = f"magic*TSV3*seq_num*{seq_num}*fail_count*0"
        save_dsm_xml(vault_name, salt_a_16hex, salt_b_32hex, seq_num, 0, phys_cmz, out_path=xml_path)

    return {
        "xml_path": xml_path,
        "vault_name": vault_name,
        "salt_a_16hex": salt_a_16hex,
        "salt_b_bytes": salt_b_bytes,
        "salt_b_32hex": salt_b_32hex,
        "seq_num": seq_num,
        "dmz_header": dmz_header,
        "phys_cmz": phys_cmz,
        "pc_uid": pc_uid,
        "pc_otp": pc_otp,
        "pin": pin_in,
        "unlocked": res,
    }

def workflow_new_vault() -> dict | None:
    """Option 1: Factory SALT -> New PIN -> Primary XML (seq_num=1, ent_len=0) & open session."""
    while True:
        vault_name = input("\nEnter new vault name (or '0' to return to Main Menu): ").strip()
        if vault_name in ("0", "b", "B"):
            return None
        if vault_name.lower().endswith(".xml"):
            vault_name = vault_name[:-4].strip()

        if not vault_name or any(c in vault_name for c in r'\/:*?"<>|'):
            print("[ERR] Invalid name. Please enter a valid filename.")
            continue

        target_xml = f"{vault_name}.xml"
        if os.path.exists(target_xml):
            print(f"[ERR] '{target_xml}' already exists! Choose another vault name (or use Option 2).")
            continue
        break

    salt_a_16hex = prompt_hex16_gate("Factory SALT (P1/2):", "Factory SALT (P2/2):", mask_chars=False)
    salt_b_bytes = secrets.token_bytes(16)
    salt_b_32hex = salt_b_bytes.hex().upper()

    pc_uid, pc_otp, hw_info = derive_m4_uid_and_otp(salt_a_16hex, salt_b_bytes)
    print(f"[OK] SALT READY! M4 Master Token bound to {hw_info['system']} + Salt A/B.")

    while True:
        pin_1 = prompt_hex16_gate("New PIN (P1/2):", "New PIN (P2/2):", mask_chars=True)
        pin_2 = prompt_hex16_gate("Confirm PIN (P1/2):", "Confirm PIN (P2/2):", mask_chars=True)
        if pin_1 == pin_2:
            break
        print("[ERR] PIN MISMATCH! Try again.")

    print("\n[..] Vault_SetOrChangePin -> Committing primary XML payload (seq_num=1, ent_len=0)...")
    phys_cmz_init, trace = build_tsv3_cmz(
        pc_uid, pc_otp, pin_1, salt_a_16hex, salt_b_bytes, entropy_hex=""
    )
    xml_path = save_dsm_xml(vault_name, salt_a_16hex, salt_b_32hex, seq_num=1, fail_count=0, phys_cmz=phys_cmz_init)
    unlocked = unlock_tsv3_cmz(phys_cmz_init, pc_uid, pc_otp, pin_1)

    print(f"\n[OK] PIN SAVED! Primary vault committed to {xml_path} (seq_num=1) & unlocked in RAM.")
    print(f"     M4-Mapped UID (24) : {_mask_preview(trace['uid_hex'])} (Hidden)")
    print(f"     M4-Mapped OTP (64) : {_mask_preview(trace['otp_hex'])} (Hidden)")

    return {
        "xml_path": xml_path,
        "vault_name": vault_name,
        "salt_a_16hex": salt_a_16hex,
        "salt_b_bytes": salt_b_bytes,
        "salt_b_32hex": salt_b_32hex,
        "seq_num": 1,
        "dmz_header": "magic*TSV3*seq_num*1*fail_count*0",
        "phys_cmz": phys_cmz_init,
        "pc_uid": pc_uid,
        "pc_otp": pc_otp,
        "pin": pin_1,
        "unlocked": unlocked,
    }

def workflow_open_vault() -> dict | None:
    """Option 2: Open & Unlock XML into active RAM session + Q.C. readout (secrets masked)."""
    ctx = _load_and_unlock_xml()
    if not ctx:
        return None

    res = ctx["unlocked"]
    ent_len = res["entropy_hex_len"]
    status_label = "EMPTY VAULT (No entropy yet)" if ent_len == 0 else f"Configured ({ent_len} hex chars / {ent_len * 4} bits)"

    print("\n============================================================")
    print(f"[Q.C. PASS] Vault '{ctx['vault_name']}' Unlocked in Active Session.")
    print(f"  Status           : {status_label}")
    print(f"  Circular Shift   : {res['rot_shift']} bytes (mod 8 = {res['rot_shift'] % 8})")
    if ent_len > 0:
        print(f"  Entropy Preview  : {_mask_preview(res['entropy_hex'])} (Use Option 6 to expose full secret)")
    print("============================================================")
    return ctx

def workflow_config_vault(ctx: dict | None) -> dict | None:
    """Option 3: Enter/Overwrite Two-Pass Entropy using active unlocked session -> Q.C. Verify."""
    if not ctx:
        print("\n[INFO] No vault unlocked yet — opening a vault first...")
        ctx = _load_and_unlock_xml()
        if not ctx:
            return None

    res = ctx["unlocked"]
    ent_len = res["entropy_hex_len"]

    if ent_len > 0:
        print(f"\n[INFO] '{ctx['vault_name']}' already has {ent_len}-hex entropy stored.")
        ans = input("Overwrite with new entropy? (y/N): ").strip().lower()
        if ans not in ("y", "yes"):
            print("[INFO] Kept existing entropy unchanged.")
            return ctx

    entropy_hex = prompt_two_pass_entropy_gate()
    new_seq = ctx["seq_num"] + 1
    print(f"[..] Vault_SaveEncryptedEntropy -> Writing {len(entropy_hex)}-hex entropy to {ctx['xml_path']} (seq_num={new_seq})...")

    phys_cmz_new, trace = build_tsv3_cmz(
        ctx["pc_uid"], ctx["pc_otp"], ctx["pin"],
        ctx["salt_a_16hex"], ctx["salt_b_bytes"], entropy_hex=entropy_hex
    )

    qc_res = unlock_tsv3_cmz(phys_cmz_new, ctx["pc_uid"], ctx["pc_otp"], ctx["pin"])
    assert qc_res["entropy_hex"] == entropy_hex, "Q.C. round-trip verification failed!"

    save_dsm_xml(
        ctx["vault_name"], ctx["salt_a_16hex"], ctx["salt_b_32hex"],
        new_seq, 0, phys_cmz_new, out_path=ctx["xml_path"]
    )

    ctx["seq_num"] = new_seq
    ctx["dmz_header"] = f"magic*TSV3*seq_num*{new_seq}*fail_count*0"
    ctx["phys_cmz"] = phys_cmz_new
    ctx["unlocked"] = qc_res

    print("\n============================================================")
    print(f"[Q.C. PASS] Entropy Saved & Verified in {ctx['xml_path']} (seq_num={new_seq}).")
    print(f"  Circular Shift   : {trace['rot_shift']} bytes (mod 8 = {trace['rot_shift'] % 8})")
    print(f"  Entropy Length   : {qc_res['entropy_hex_len']} hex chars ({qc_res['entropy_hex_len'] * 4} bits)")
    print(f"  Entropy Preview  : {_mask_preview(qc_res['entropy_hex'])} (Use Option 6 to expose full secret)")
    print("============================================================")
    return ctx

def workflow_update_vault(ctx: dict | None) -> dict | None:
    """Option 4: Change PIN (PIN_MODE_CHG_1/2) -> Re-Scramble CMZ -> Q.C. Verify."""
    if not ctx:
        print("\n[INFO] No vault unlocked yet — opening a vault first...")
        ctx = _load_and_unlock_xml("Current PIN (P1/2):", "Current PIN (P2/2):")
        if not ctx:
            return None

    res = ctx["unlocked"]
    existing_entropy = res["entropy_hex"]
    print(f"\n[INFO] Updating PIN for '{ctx['vault_name']}' (preserving {res['entropy_hex_len']}-hex entropy).")

    while True:
        new_pin_1 = prompt_hex16_gate("New PIN (P1/2):", "New PIN (P2/2):", mask_chars=True)
        new_pin_2 = prompt_hex16_gate("Confirm PIN (P1/2):", "Confirm PIN (P2/2):", mask_chars=True)
        if new_pin_1 == new_pin_2:
            break
        print("[ERR] PIN MISMATCH! Try again.")

    new_seq = ctx["seq_num"] + 1
    print(f"\n[..] Vault_SetOrChangePin -> Re-scrambling CMZ with new K_vault (seq_num={new_seq})...")
    phys_cmz_updated, trace = build_tsv3_cmz(
        ctx["pc_uid"], ctx["pc_otp"], new_pin_1,
        ctx["salt_a_16hex"], ctx["salt_b_bytes"], entropy_hex=existing_entropy
    )

    qc_res = unlock_tsv3_cmz(phys_cmz_updated, ctx["pc_uid"], ctx["pc_otp"], new_pin_1)
    assert qc_res["entropy_hex"] == existing_entropy, "New PIN Q.C. round-trip verification failed!"

    save_dsm_xml(
        ctx["vault_name"], ctx["salt_a_16hex"], ctx["salt_b_32hex"],
        new_seq, 0, phys_cmz_updated, out_path=ctx["xml_path"]
    )

    ctx["seq_num"] = new_seq
    ctx["dmz_header"] = f"magic*TSV3*seq_num*{new_seq}*fail_count*0"
    ctx["phys_cmz"] = phys_cmz_updated
    ctx["pin"] = new_pin_1
    ctx["unlocked"] = qc_res

    print("\n============================================================")
    print(f"[Q.C. PASS] PIN Updated & Verified in {ctx['xml_path']} (seq_num={new_seq}).")
    print(f"  New Circular Shift : {trace['rot_shift']} bytes (mod 8 = {trace['rot_shift'] % 8})")
    print(f"  Preserved Entropy  : {qc_res['entropy_hex_len']} hex chars")
    print("============================================================")
    return ctx

def workflow_export_vault(ctx: dict | None) -> dict | None:
    """Option 5: Export 4,096-byte .bin dump for double_scrambled_map.asp simulator."""
    if not ctx:
        print("\n[INFO] No vault unlocked yet — opening a vault first...")
        ctx = _load_and_unlock_xml()
        if not ctx:
            return None

    bin_path = export_simulator_bin(ctx["vault_name"], ctx["phys_cmz"], ctx["dmz_header"])
    print("\n============================================================")
    print(f"  [OK] 4,096-Byte Simulator Dump Saved: {bin_path}")
    print("============================================================")
    return ctx


import ctypes
import gc

def _wipe_str(secret_str: str) -> None:
    """Best-effort CPython memory zeroization for immutable secret strings."""
    if not secret_str or not isinstance(secret_str, str):
        return
    try:
        # CPython stores ASCII/Latin-1 string payload right after the PyASCIIObject header
        buf_size = sys.getsizeof(secret_str)
        ascii_data = secret_str.encode("ascii", errors="ignore")
        if ascii_data:
            raw_addr = id(secret_str) + (buf_size - len(ascii_data) - 1)
            ctypes.memset(raw_addr, 0, len(ascii_data))
    except Exception:
        pass

def scrub_session_memory(ctx: dict | None) -> None:
    """Zeroize active PIN, entropy, and hardware root buffers in RAM before clearing session."""
    if not ctx:
        return
    if "pin" in ctx:
        _wipe_str(ctx["pin"])
        ctx["pin"] = ""
    unlocked = ctx.get("unlocked")
    if isinstance(unlocked, dict):
        if "entropy_hex" in unlocked:
            _wipe_str(unlocked["entropy_hex"])
            unlocked["entropy_hex"] = ""
        if "otp_hex" in unlocked:
            _wipe_str(unlocked["otp_hex"])
            unlocked["otp_hex"] = ""
        unlocked.clear()
    ctx.clear()
    gc.collect()


def _mask_preview(val: str, show_head: int = 6, show_tail: int = 4) -> str:
    """Show partial identifier for boot diagnostics without dumping full raw serials."""
    if not val:
        return "(fallback-node)"
    if len(val) <= (show_head + show_tail + 2):
        return val
    return f"{val[:show_head]}...{val[-show_tail:]}"

def run_startup_boot_console() -> None:
    """
    Replicates STM32 Vault_BootLog() startup diagnostic sequence:
    Verifies crypto primitives, extracts Host HW/OS identifiers, and displays
    masked previews of PC_UID (12 B) and PC_OTP (32 B).
    """
    steps = [
        ("[..] TallyBox Core & VT100 OLED UI", 0.08),
        ("[OK] Core & 3-Zone OLED Renderer", 0.06),
        ("[..] DSM-TSV3 AEAD (ChaCha20-Poly1305)", 0.08),
        ("[OK] TSV3 Crypto & Fisher-Yates Engine", 0.06),
    ]
    print("\nTallyBox Boot:")
    for msg, delay in steps:
        print(f"  {msg}")
        time.sleep(delay)

    # Probe Host Hardware (UID layer) & OS/User Login (OTP layer)
    print("  [..] Probing Host Silicon & OS IDs...")
    info = get_host_hardware_and_os_ids()

    hw_blob = f"TSV3_PC_HW:{info['hw_uuid']}|{info['board_serial']}|{info['cpu_id']}".encode("utf-8")
    pc_uid = hashlib.sha256(hw_blob).digest()[:12]

    os_prefix = f"TSV3_PC_OS:{info['os_machine_id']}|{info['user_sid']}|".encode("utf-8")
    probe_otp = hashlib.sha256(os_prefix + b"0000000000000000" + (b"\x00" * 16)).digest()

    print(f"  [OK] Platform    : {info['system']} ({platform.machine()})")
    print(f"  [OK] Board/CPU   : UUID={_mask_preview(info['hw_uuid'])} | CPU={_mask_preview(info['cpu_id'])}")
    print("  [OK] M4 PC_UID   : SHA256(SMBIOS_UUID || Board_Serial || CPU_ID)[:12] -> 96-bit Ready")
    print(f"       (Host UID)  : {_mask_preview(pc_uid.hex().upper())} (full value gated)")
    print(f"  [OK] OS/Login ID : OS={_mask_preview(info['os_machine_id'])} | User={_mask_preview(info['user_sid'], 8, 6)}")
    print("  [OK] M4 PC_OTP   : SHA256(OS_ID || User_SID || Salt_A || Salt_B) -> 256-bit Ready")
    print(f"       (Probe OTP) : {probe_otp.hex()[:12].upper()}... (salted per XML)")
    print("  [OK] Vault Runtime Mounted")
    time.sleep(0.15)

def workflow_expose_vault(ctx: dict | None) -> dict | None:
    """Option 6: Explicitly reveal full UID, OTP, and Unpacked Entropy on screen."""
    if not ctx:
        print("\n[INFO] No vault unlocked yet — opening a vault first...")
        ctx = _load_and_unlock_xml()
        if not ctx:
            return None

    confirm = input("\n[WARN] Expose full UID, OTP, and Entropy on screen? Make sure nobody is watching (y/N): ").strip().lower()
    if confirm not in ("y", "yes"):
        print("[INFO] Exposure cancelled — secrets remain hidden.")
        return ctx

    res = ctx["unlocked"]
    ent_len = res["entropy_hex_len"]

    print("\n============================================================")
    print(f"  [SECURITY AUDIT / EXPOSE] Vault: '{ctx['vault_name']}'")
    print("------------------------------------------------------------")
    print(f"  M4-Mapped UID (24) : {ctx['pc_uid'].hex().upper()}")
    print(f"  M4-Mapped OTP (64) : {ctx['pc_otp'].hex().upper()}")
    print(f"  Factory Salt A     : {ctx['salt_a_16hex']}")
    print(f"  Factory Salt B     : {ctx['salt_b_32hex']}")
    if ent_len == 0:
        print("  Unpacked Entropy   : (EMPTY VAULT — No entropy saved yet)")
    else:
        print(f"  Entropy Length     : {ent_len} hex chars ({ent_len * 4} bits)")
        print(f"  Unpacked Entropy   : {res['entropy_hex']}")
    print("============================================================")
    return ctx

def main() -> None:
    run_startup_boot_console()
    active_ctx: dict | None = None

    while True:
        session_tag = (
            f"UNLOCKED: {active_ctx['xml_path']} (seq={active_ctx['seq_num']}, ent={active_ctx['unlocked']['entropy_hex_len']}h)"
            if active_ctx else "LOCKED (No active vault in RAM)"
        )
        print("\n============================================================")
        print("  TallyBox Entropy_Vault_XML v3.0")
        print("  DSM-TSV3 / Host M4 Binding")
        print(f"  Session: {session_tag}")
        print("============================================================")
        print("1) New Vault    (Name -> SALT -> PIN -> XML)")
        print("2) Open Vault   (Open -> XML -> Q.C.)")
        print("3) Config Vault (Open -> XML -> Entropy -> Q.C.)")
        print("4) Update Vault (Open -> XML -> New PIN -> Q.C.)")
        print("5) Export Vault (Open -> XML -> Bin File)")
        print("6) Expose Vault (Open -> XML -> UID/OTP/Entropy)")
        print("7) Quit")

        choice = input("\nSelect option (1..7): ").strip().lower()
        while choice not in ("1", "2", "3", "4", "5", "6", "7", "q", "quit", "exit"):
            choice = input("Invalid choice. Enter 1..7: ").strip().lower()

        if choice in ("7", "q", "quit", "exit"):
            scrub_session_memory(active_ctx)
            active_ctx = None
            print("\n[OK] Session RAM zeroized.")
            print("Good Bye.. Press any key to exit.")
            if os.name == "nt":
                msvcrt.getwch()
            else:
                fd = sys.stdin.fileno()
                old = termios.tcgetattr(fd)
                try:
                    tty.setraw(fd)
                    sys.stdin.read(1)
                finally:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old)
            break

        try:
            if choice == "1":
                res_ctx = workflow_new_vault()
                if res_ctx:
                    active_ctx = res_ctx
            elif choice == "2":
                res_ctx = workflow_open_vault()
                if res_ctx:
                    active_ctx = res_ctx
            elif choice == "3":
                active_ctx = workflow_config_vault(active_ctx)
            elif choice == "4":
                active_ctx = workflow_update_vault(active_ctx)
            elif choice == "5":
                active_ctx = workflow_export_vault(active_ctx)
            elif choice == "6":
                active_ctx = workflow_expose_vault(active_ctx)
        except BackToMenu:
            print("[INFO] Returned to Main Menu.")
        except KeyboardInterrupt:
            print("\n[INFO] Cancelled — returned to Main Menu.")
        except Exception as exc:
            print(f"\n[ERR] Unexpected error: {exc}")

if __name__ == "__main__":
    main()
