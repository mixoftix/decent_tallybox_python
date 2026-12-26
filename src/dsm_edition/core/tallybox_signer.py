#!/usr/bin/env python3
"""
TallyBox Unified Wire-Frame Signer Abstraction
Module: tallybox_signer.py (Version 3.0)
Updated: 2026-12-23

Unifies Vault_Hard (STM32 via USB CDC or Custom HID) and Vault_XML (DSM-TSV3)
behind a single wire-frame protocol (PING#, HUID#, pubkey~...#, publock~...#, sign~...#).
Both signers receive raw protocol frames, interpret/validate them, and emit
standard '#' terminated responses—ready for CLI, local API, or AI agent routing.

Copyright (c) 2026 shahiN Noursalehi. All rights reserved.
Licensed for academic, research, and audit purposes only (see LICENSE).
Commercial use, execution, modification, or redistribution outside this repository is prohibited.

MixofTix Was Here!
"""

import os
import sys
import time
import base64
import hashlib
import struct
from abc import ABC, abstractmethod

import core.tallybox_crypto as tcrypto
import tallybox_entropy_3_0 as tentropy


# Optional hardware transport libraries (only required when using Vault_Hard)
try:
    import serial
    import serial.tools.list_ports
except ImportError:
    serial = None

try:
    import hid
except ImportError:
    hid = None

# =========================================================================
# --- 1. WIRE-FRAME PARSER (STRING SPLIT) & BASE INTERFACE ---
# =========================================================================
def split_wire_frame(frame: str) -> list[str]:
    """
    Parse '<cmd>~<tag>~<payload>#' into a 3-element list [cmd, tag, payload]
    using simple string-split.
    """
    clean = frame.strip()
    if clean.endswith("#"):
        clean = clean[:-1]
    parts = clean.split("~", 2)
    while len(parts) < 3:
        parts.append("")
    return parts

class TallyWireSigner(ABC):
    """Unified protocol signer interface shared by Vault_Hard and Vault_XML."""

    @property
    @abstractmethod
    def mode_label(self) -> str:
        """Human-readable label ('Vault_Hard [HID]' or 'Vault_XML [shahin.xml]')."""

    @abstractmethod
    def send_frame(self, frame: str, timeout_sec: float = 60.0) -> str:
        """Send a '#' terminated command frame and return the '#' terminated reply."""

    @abstractmethod
    def wait_next_frame(self, timeout_sec: float = 60.0) -> str:
        """Wait for the next unsolicited '#' terminated frame (e.g., after 'waiting')."""

    @abstractmethod
    def close(self) -> None:
        """Zeroize secrets or close hardware transport handles."""

# =========================================================================
# --- 2. HARDWARE VAULT SIGNER (STM32 VIA USB CDC OR CUSTOM HID) ---
# =========================================================================
TALLY_USB_VID = 0x0483
TALLY_USB_PIDS = {0x5740: "TallyGate", 0x5741: "TallySafe Direct"}
TALLY_HID_USAGE_PAGE = 0xFF00

class HardwareVaultSigner(TallyWireSigner):
    """
    Direct Python port of TallySafeSerialClient.cs supporting:
    - Custom HID (VID:0x0483, PID:0x5740/0x5741, UsagePage:0xFF00, 65-byte reports)
    - USB CDC Serial COM Port (115200 / 9600 bps)
    """

    def __init__(self, transport: str, target: str | dict, baudrate: int = 115200):
        self._transport = transport.upper()  # "HID" or "CDC"
        self._ser = None
        self._hid_dev = None
        self._rx_buf = ""
        self._label = ""

        if self._transport == "HID":
            if hid is None:
                raise RuntimeError("Python 'hidapi' package is not installed. Run: pip install hidapi")
            if not isinstance(target, dict) or "path" not in target:
                raise ValueError("Invalid HID device descriptor.")
            dev = hid.device()
            dev.open_path(target["path"])
            dev.set_nonblocking(True)
            self._hid_dev = dev
            pid = target.get("product_id", 0)
            pname = TALLY_USB_PIDS.get(pid, "TallySafe HID")
            self._label = f"Vault_Hard [HID: {pname} 0x{pid:04X}]"
        elif self._transport == "CDC":
            if serial is None:
                raise RuntimeError("Python 'pyserial' package is not installed. Run: pip install pyserial")
            port_name = str(target)
            self._ser = serial.Serial(
                port=port_name,
                baudrate=baudrate,
                bytesize=serial.EIGHTBITS,
                parity=serial.PARITY_NONE,
                stopbits=serial.STOPBITS_ONE,
                timeout=0.05,
            )
            self._label = f"Vault_Hard [CDC: {port_name} @ {baudrate}]"
        else:
            raise ValueError(f"Unsupported transport '{transport}' (expected 'HID' or 'CDC').")

    @property
    def mode_label(self) -> str:
        return self._label

    @staticmethod
    def enumerate_hid_devices() -> list[dict]:
        if hid is None:
            raise RuntimeError("Python 'hidapi' package is not installed. Run: pip install hidapi")
        found = []
        for info in hid.enumerate(TALLY_USB_VID):
            pid = info.get("product_id", 0)
            if pid not in TALLY_USB_PIDS:
                continue
            usage_page = info.get("usage_page", 0)
            # Match Vendor UsagePage 0xFF00 (64B report) or fallback if OS hides usage_page
            if usage_page in (TALLY_HID_USAGE_PAGE, 0):
                found.append(info)
        return found


    @staticmethod
    def enumerate_cdc_ports() -> list[str]:
        if serial is None:
            return []
        return [p.device for p in serial.tools.list_ports.comports()]

    def send_frame(self, frame: str, timeout_sec: float = 60.0) -> str:
        if not frame.endswith("#"):
            frame += "#"

        if self._transport == "CDC":
            if not self._ser or not self._ser.is_open:
                raise RuntimeError("CDC Serial port is closed.")
            self._ser.write(frame.encode("ascii"))
            self._ser.flush()
        else:
            if not self._hid_dev:
                raise RuntimeError("Custom HID device is closed.")
            raw_ascii = frame.encode("ascii")
            for off in range(0, len(raw_ascii), 64):
                chunk = raw_ascii[off:off + 64]
                # Report ID 0x00 + 64-byte zero-padded payload = 65 bytes
                report = b"\x00" + chunk + (b"\x00" * (64 - len(chunk)))
                self._hid_dev.write(report)

        return self._read_next_frame(timeout_sec)

    def wait_next_frame(self, timeout_sec: float = 60.0) -> str:
        return self._read_next_frame(timeout_sec)

    def _read_next_frame(self, timeout_sec: float) -> str:
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            chunk_str = ""
            if self._transport == "CDC":
                waiting = self._ser.in_waiting if self._ser else 0
                raw = self._ser.read(waiting or 1)
                if raw:
                    chunk_str = raw.decode("ascii", errors="ignore")
            else:
                data = self._hid_dev.read(64)
                if data:
                    # Trim trailing null padding bytes
                    trimmed = bytes(b for b in data if b != 0)
                    chunk_str = trimmed.decode("ascii", errors="ignore")
                else:
                    time.sleep(0.01)

            if not chunk_str:
                continue

            for ch in chunk_str:
                if ch in ("\r", "\n"):
                    continue
                if ch == "#":
                    complete = self._rx_buf + "#"
                    self._rx_buf = ""
                    if len(complete) > 1:
                        return complete
                else:
                    self._rx_buf += ch
                    if "MixofTix" in self._rx_buf:
                        self._rx_buf = ""

        raise TimeoutError(f"Timed out waiting for TallySafe response after {timeout_sec:.0f}s.")

    def close(self) -> None:
        if self._ser:
            try:
                self._ser.close()
            except Exception:
                pass
            self._ser = None
        if self._hid_dev:
            try:
                self._hid_dev.close()
            except Exception:
                pass
            self._hid_dev = None

# =========================================================================
# --- 3. SOFTWARE XML VAULT SIGNER (VIRTUAL STM32 FIRMWARE DAEMON) ---
# =========================================================================
class SoftwareXmlVaultSigner(TallyWireSigner):
    """
    Virtual TallySafe firmware running on top of a DSM-TSV3 XML vault.
    Accepts raw wire frames ('PING#', 'HUID#', 'pubkey~...#', 'publock~...#', 'sign~...#'),
    interprets the exact protocol fields, prompts for terminal [ACP]/[REJ] approval,
    derives domain keys via PBKDF2-HMAC-SHA256(entropy, domain_path, 2048), and returns
    identical '#' protocol responses.
    """

    def __init__(self, vault_ctx: dict, auto_approve: bool = False):
        if not vault_ctx or not isinstance(vault_ctx.get("unlocked"), dict):
            raise ValueError("Invalid unlocked XML vault context.")
        ent = vault_ctx["unlocked"].get("entropy_hex", "")
        if len(ent) < 64:
            raise ValueError("Selected XML vault has no entropy configured! Use tallybox_entropy_3_0.py (Option 3) first.")
        self._ctx = vault_ctx
        self._auto_approve = auto_approve
        self._label = f"Vault_XML [{vault_ctx['xml_path']} | seq={vault_ctx['seq_num']}]"

    @property
    def mode_label(self) -> str:
        return self._label

    @property
    def vault_ctx(self) -> dict:
        return self._ctx

    def close(self) -> None:
        tentropy.scrub_session_memory(self._ctx)

    def _get_entropy(self) -> str:
        ent = self._ctx.get("unlocked", {}).get("entropy_hex", "")
        if len(ent) < 64:
            raise RuntimeError("Software vault session is locked or zeroized.")
        return ent

    @staticmethod
    def _trunc_mid(val: str, head: int = 8, tail: int = 6) -> str:
        if len(val) <= (head + tail + 3):
            return val
        return f"{val[:head]}...{val[-tail:]}"

    def _prompt_virtual_oled_approval(self, header: str, rows_5: list[str], full_expand_text: str = "") -> bool:
        """
        Exact 21-char x 5-row OLED mirror of STM32 UI_DisplayApprovalRows():
        - [y / acp] : Approve & Sign
        - [e / exp] : Expand full raw payload/address text (21x5 paginated viewer)
        - [n / rej] : Reject
        """
        if self._auto_approve:
            return True

        padded = [(r[:21]).ljust(23) for r in rows_5[:5]]
        while len(padded) < 5:
            padded.append(" " * 23)

        has_expand = len(full_expand_text) > 21
        inv = "\033[7m"
        dim = "\033[2m"
        rst = "\033[0m"

        while True:
            print("\n  [TallyBox Virtual OLED]")
            print("  +-------------------------+")
            print(f"  | {header[:21]:<23} |")
            print("  +-------------------------+")
            for line in padded:
                print(f"  | {line} |")
            print("  +-------------------------+")
            b1 = f"{inv} ACP {rst}"
            b2 = f"{inv} EXP {rst}" if has_expand else f"{dim}  .  {rst}"
            b3 = f"{dim}  .  {rst}"
            b4 = f"{inv} REJ {rst}"
            print(f"  | {b1} {b2} {b3} {b4} |")
            print("  +-------------------------+")

            prompt_txt = "  Accept, Expand, or Reject? [y = ACP / e = EXP / n = REJ]: " if has_expand else "  Accept or Reject? [y = ACP / n = REJ]: "
            ans = input(prompt_txt).strip().lower()

            if ans in ("y", "yes", "acp"):
                return True
            if ans in ("n", "no", "rej", "reject", ""):
                return False
            if has_expand and ans in ("e", "exp", "expand"):
                self._show_virtual_oled_expanded(full_expand_text)

    def _show_virtual_oled_expanded(self, full_text: str) -> None:
        """Exact mirror of STM32 UI_RenderSignExpandedPage() (105 chars/page)."""
        inv = "\033[7m"
        dim = "\033[2m"
        rst = "\033[0m"
        total = len(full_text)
        total_pages = 1 if total == 0 else ((total - 1) // 105) + 1
        page = 0

        while True:
            hdr = f"Full Text (P{page + 1}/{total_pages}):"
            base = page * 105
            print("\n  [TallyBox Virtual OLED]")
            print("  +-------------------------+")
            print(f"  | {hdr[:21]:<23} |")
            print("  +-------------------------+")
            for r in range(5):
                off = base + (r * 21)
                chunk = full_text[off:off + 21].ljust(23) if off < total else (" " * 23)
                print(f"  | {chunk} |")
            print("  +-------------------------+")
            b1 = f"{inv}  <  {rst}"
            b2 = f"{dim}  .  {rst}"
            b3 = f"{inv}  ^  {rst}" if page > 0 else f"{dim}  .  {rst}"
            b4 = f"{inv}  v  {rst}" if (page + 1) < total_pages else f"{dim}  .  {rst}"
            print(f"  | {b1} {b2} {b3} {b4} |")
            print("  +-------------------------+")

            nav = input("  Expanded View [< = Back / u = Up / d = Down]: ").strip().lower()
            if nav in ("u", "up", "^") and page > 0:
                page -= 1
            elif nav in ("d", "down", "v") and (page + 1) < total_pages:
                page += 1
            else:
                return

    def _prompt_virtual_oled_verify(self, rows_5: list[str], full_expand_text: str = "") -> None:
        """Exact mirror of STM32 STATE_VERIFY_RESULT ('Sign Check' OLED with [OK] & [EXP])."""
        if self._auto_approve:
            return

        padded = [(r[:21]).ljust(23) for r in rows_5[:5]]
        while len(padded) < 5:
            padded.append(" " * 23)

        has_expand = len(full_expand_text) > 21
        inv = "\033[7m"
        dim = "\033[2m"
        rst = "\033[0m"

        while True:
            print("\n  [TallyBox Virtual OLED]")
            print("  +-------------------------+")
            print(f"  | {'Sign Check':<23} |")
            print("  +-------------------------+")
            for line in padded:
                print(f"  | {line} |")
            print("  +-------------------------+")
            b1 = f"{inv} OK  {rst}"
            b2 = f"{inv} EXP {rst}" if has_expand else f"{dim}  .  {rst}"
            b3 = f"{dim}  .  {rst}"
            b4 = f"{dim}  .  {rst}"
            print(f"  | {b1} {b2} {b3} {b4} |")
            print("  +-------------------------+")

            prompt_txt = "  Press Enter for [OK], or [e = EXP] to view full text: " if has_expand else "  Press Enter for [OK] to exit: "
            ans = input(prompt_txt).strip().lower()
            if has_expand and ans in ("e", "exp", "expand"):
                self._show_virtual_oled_expanded(full_expand_text)
            else:
                return


    def send_frame(self, frame: str, timeout_sec: float = 60.0) -> str:
        parts = split_wire_frame(frame)
        cmd = parts[0].lower()
        curve_or_coin = parts[1]
        payload = parts[2]

        # 1. PING#
        if cmd == "ping":
            ent = self._ctx.get("unlocked", {}).get("entropy_hex", "")
            if len(ent) >= 64:
                return "PONG~SOFT_VAULT~READY#"
            return "PONG~SOFT_VAULT~NO_ENTROPY#"

        # 2. HUID#
        if cmd == "huid":
            uid_bytes = self._ctx["pc_uid"]
            huid = hashlib.sha256(b"TallySafe_USB_HUID:" + uid_bytes).digest()[:12]
            return f"HUID~{huid.hex().upper()}#"

        # 3. pubkey~<domain_path>#
        if cmd == "pubkey":
            if curve_or_coin.startswith("nnmod251|"):
                return "pubkey~err~curve#"
            path_parts = curve_or_coin.split("|")
            if len(path_parts) < 5:
                return "pubkey~err~curve#"
            curve = path_parts[0]
            # On Solana, SPL tokens (usdc/eurc/usdt) share the base 5-part owner keypair
            derive_path = "|".join(path_parts[:5]) if (curve == "ed25519" and path_parts[1] == "sol") else curve_or_coin
            try:
                priv_32 = tcrypto.derive_domain_privkey(self._get_entropy(), derive_path)
                pub_hex = tcrypto.derive_compressed_pubkey(curve, priv_32)
                return f"pubkey~{curve_or_coin}~{pub_hex}#"
            except Exception as exc:
                return f"pubkey~{curve_or_coin}~err_ecc:{exc}#"

        # 4. publock~<nnmod251_path>~<sess_idx>#
        if cmd == "publock":
            if not curve_or_coin.startswith("nnmod251|") or not payload.isdigit():
                return "publock~err~fmt#"
            sess_idx = int(payload)
            try:
                priv_32 = tcrypto.derive_domain_privkey(self._get_entropy(), curve_or_coin)
                lock_hex = tcrypto.nn251_derive_session_lock(priv_32, curve_or_coin, sess_idx)
                return f"publock~{curve_or_coin}~{sess_idx}|{lock_hex}#"
            except Exception as exc:
                return f"publock~{curve_or_coin}~err_nn:{exc}#"

        # 4B. verify~<curve>~<pub_hex>|<sig_b64>|<raw_msg>#
        if cmd == "verify":
            return self._handle_verify_command(curve_or_coin.strip().lower(), payload)

        # 5. sign~<domain_path>~<tx_payload>#
        if cmd == "sign":
            return self._handle_sign_command(curve_or_coin, payload)

        return "FIRM~ERR~UNKNOWN#"

    def wait_next_frame(self, timeout_sec: float = 60.0) -> str:
        raise RuntimeError("SoftwareXmlVaultSigner handles approval synchronously inside send_frame().")

    @staticmethod
    def _der_to_raw64(der: bytes) -> bytes:
        r_len = der[3]
        r_b = der[4:4 + r_len]
        s_len = der[5 + r_len]
        s_b = der[6 + r_len:6 + r_len + s_len]
        if r_b and r_b[0] == 0:
            r_b = r_b[1:]
        if s_b and s_b[0] == 0:
            s_b = s_b[1:]
        return r_b.rjust(32, b"\x00") + s_b.rjust(32, b"\x00")

    def _handle_sign_command(self, domain_path: str, payload: str) -> str:
        """
        Interpret the exact wire payload generated by TxRequestUtxo, TxRequestEvm,
        TxRequestSol, TxRequestZkl, and TxRequestGpp, render the 21x5 STM32-matched
        Virtual OLED approval screen, and sign.
        """
        path_parts = domain_path.split("|")
        if len(path_parts) < 5:
            return "sign~err~coin#"

        curve = path_parts[0].lower()
        coin = path_parts[1].lower()
        edition = path_parts[2].lower()
        net = path_parts[3].lower()
        acct = path_parts[4]
        chain_tag = f"{'test' if net == 'testnet' else 'main'} #{acct}"

        try:
            derive_path = "|".join(path_parts[:5]) if ((curve == "ed25519" and coin == "sol") or (curve == "secp256r1" and coin == "gpp")) else domain_path
            priv_32 = tcrypto.derive_domain_privkey(self._get_entropy(), derive_path)

            # -------------------------------------------------------------
            # FAMILY 1: UTXO (secp256k1|<btc|ltc>|segwit|<net>|<acct>)
            # -------------------------------------------------------------
            if curve == "secp256k1" and edition == "segwit" and coin in ("btc", "ltc"):
                fields = payload.split("|")
                if len(fields) != 3:
                    return f"sign~{domain_path}~err_fmt#"
                in_tokens = [t for t in fields[0].split(",") if t]
                to_addr, out_sat_str = fields[1].rsplit(":", 1)
                out_sat = int(out_sat_str)
                fee_sat = int(fields[2])

                inputs = []
                total_in = 0
                for tok in in_tokens:
                    txid_h, vout_s, amt_s = tok.split(":")
                    amt_v = int(amt_s)
                    total_in += amt_v
                    inputs.append((txid_h, int(vout_s), amt_v))

                change_sat = total_in - out_sat - fee_sat
                eff_fee = (fee_sat + change_sat) if (0 < change_sat < 546) else fee_sat
                rows = [
                    f"Coin: {coin.upper()} ({len(inputs)} in)",
                    f"Chain: {chain_tag}",
                    f"To: {self._trunc_mid(to_addr, 7, 6)}",
                    f"Amt: {out_sat / 1e8:.8f}",
                    f"Fee: {eff_fee / 1e8:.8f}",
                ]
                if not self._prompt_virtual_oled_approval("Sign?", rows, payload):
                    return f"sign~{domain_path}~rejected#"

                comp_pub = tcrypto.hex_to_bytes(tcrypto.derive_compressed_pubkey("secp256k1", priv_32))
                self_pkh20 = tcrypto.hash160(comp_pub)
                to_pkh20 = tcrypto.decode_segwit_prog20(to_addr)

                prevouts = b"".join(bytes.fromhex(txid)[::-1] + struct.pack("<I", vout) for txid, vout, _ in inputs)
                seqs = b"".join(struct.pack("<I", 0xFFFFFFFD) for _ in inputs)
                outs_buf = struct.pack("<Q", out_sat) + bytes([22, 0x00, 0x14]) + to_pkh20
                if change_sat >= 546:
                    outs_buf += struct.pack("<Q", change_sat) + bytes([22, 0x00, 0x14]) + self_pkh20

                h_prev = tcrypto.double_sha256(prevouts)
                h_seq = tcrypto.double_sha256(seqs)
                h_out = tcrypto.double_sha256(outs_buf)
                script_code = bytes([0x19, 0x76, 0xA9, 0x14]) + self_pkh20 + bytes([0x88, 0xAC])

                sigs_b64 = []
                for txid, vout, amt_v in inputs:
                    preimage = (
                        struct.pack("<I", 2)
                        + h_prev
                        + h_seq
                        + bytes.fromhex(txid)[::-1]
                        + struct.pack("<I", vout)
                        + script_code
                        + struct.pack("<Q", amt_v)
                        + struct.pack("<I", 0xFFFFFFFD)
                        + h_out
                        + struct.pack("<II", 0, 1)
                    )
                    sighash = tcrypto.double_sha256(preimage)
                    der_sig = tcrypto.sign_digest_k1_der_sighash(priv_32, sighash, 0x01)
                    sigs_b64.append(base64.b64encode(der_sig).decode("ascii"))

                return f"sign~{domain_path}~{','.join(sigs_b64)}#"

            # -------------------------------------------------------------
            # FAMILY 2: EVM (secp256k1|<eth|bnb|etc>|base58|<net>|<acct>)
            # -------------------------------------------------------------
            if curve == "secp256k1" and coin in ("eth", "bnb", "etc"):
                fields = payload.split("|")
                if len(fields) != 7:
                    return f"sign~{domain_path}~err_fmt#"
                chain_id = int(fields[0], 16)
                nonce = int(fields[1], 16)
                to_bytes = bytes.fromhex(fields[2])
                val_wei = int(fields[3], 16)
                max_fee = int(fields[4], 16)
                max_prio = int(fields[5], 16)
                gas_lim = int(fields[6], 16)
                to_addr_0x = "0x" + fields[2]

                rows = [
                    f"Coin: {coin.upper()} (ID:{chain_id})",
                    f"Chain: {chain_tag}",
                    f"To: {self._trunc_mid(to_addr_0x, 7, 6)}",
                    f"Amt: {val_wei / 1e18:.8f}",
                    f"Fee: {(max_fee * gas_lim) / 1e18:.8f}",
                ]
                if not self._prompt_virtual_oled_approval("Sign?", rows, to_addr_0x):
                    return f"sign~{domain_path}~rejected#"

                is_legacy = coin == "etc" or chain_id in (61, 63)
                if is_legacy:
                    unsigned = tcrypto.rlp_encode_list([
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(nonce)),
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(max_fee)),
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(gas_lim)),
                        tcrypto.rlp_encode_bytes(to_bytes),
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(val_wei)),
                        tcrypto.rlp_encode_bytes(b""),
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(chain_id)),
                        tcrypto.rlp_encode_bytes(b""),
                        tcrypto.rlp_encode_bytes(b""),
                    ])
                else:
                    rlp_body = tcrypto.rlp_encode_list([
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(chain_id)),
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(nonce)),
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(max_prio)),
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(max_fee)),
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(gas_lim)),
                        tcrypto.rlp_encode_bytes(to_bytes),
                        tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(val_wei)),
                        tcrypto.rlp_encode_bytes(b""),
                        tcrypto.rlp_encode_list([]),
                    ])
                    unsigned = b"\x02" + rlp_body

                sighash = tcrypto.keccak256(unsigned)
                sig65 = tcrypto.sign_digest_k1_evm(priv_32, sighash)
                return f"sign~{domain_path}~{base64.b64encode(sig65).decode('ascii')}#"
            # -------------------------------------------------------------
            # FAMILY 3: SOL / SPL (ed25519|sol|base58|<net>|<acct>[|<spl>])
            # -------------------------------------------------------------
            if curve == "ed25519" and coin == "sol":
                fields = payload.split("|")
                if len(fields) != 5:
                    return f"sign~{domain_path}~err_fmt#"
                net_flag = fields[0]
                to_pub32 = bytes.fromhex(fields[1])
                raw_amt = int(fields[2])
                fee_lamports = int(fields[3])
                bh32 = bytes.fromhex(fields[4])
                spl_tag = path_parts[5].lower() if len(path_parts) >= 6 else "sol"

                from_pub32 = bytes.fromhex(tcrypto.derive_compressed_pubkey("ed25519", priv_32))
                to_b58 = tcrypto.base58_encode(to_pub32)

                from core.tallybox_builders import TxBuilderSol
                if spl_tag == "sol":
                    amt_fmt = f"{raw_amt / 1e9:.8f}"
                    fee_fmt = f"{fee_lamports / 1e9:.8f}"
                    msg = TxBuilderSol.build_transfer_message_150(from_pub32, to_pub32, raw_amt, bh32)
                else:
                    tok = TxBuilderSol.SPL_TOKENS[spl_tag]
                    is_test = (net_flag == "t") or (net == "testnet")
                    ata_tag = " @" if fee_lamports >= TxBuilderSol.ATA_RENT_LAMPORTS else ""
                    amt_fmt = f"{raw_amt / (10 ** tok.decimals):.6f}"
                    fee_fmt = f"{fee_lamports / 1e9:.8f}{ata_tag}"
                    if fee_lamports >= TxBuilderSol.ATA_RENT_LAMPORTS:
                        msg, _, _ = TxBuilderSol.build_create_ata_and_transfer_320(
                            from_pub32, to_pub32, raw_amt, bh32, tok, is_test
                        )
                    else:
                        msg, _, _ = TxBuilderSol.build_transfer_checked_214(
                            from_pub32, to_pub32, raw_amt, bh32, tok, is_test
                        )

                rows = [
                    f"Coin: {spl_tag.upper()}",
                    f"Chain: {chain_tag}",
                    f"To: {self._trunc_mid(to_b58, 7, 6)}",
                    f"Amt: {amt_fmt}",
                    f"Fee: {fee_fmt}",
                ]
                if not self._prompt_virtual_oled_approval("Sign?", rows, to_b58):
                    return f"sign~{domain_path}~rejected#"

                sig64 = tcrypto.sign_message_ed25519(priv_32, msg)
                return f"sign~{domain_path}~{base64.b64encode(sig64).decode('ascii')}#"

            # -------------------------------------------------------------
            # FAMILY 4: ZKL (nnmod251|<azm>|zklock168|<net>|<acct>)
            # -------------------------------------------------------------
            if curve == "nnmod251" and edition == "zklock168":
                fields = payload.split("|")
                if len(fields) != 3:
                    return f"sign~{domain_path}~err_fmt#"
                to_addr, amt_str, sess_str = fields[0], fields[1], fields[2]
                sess_idx = int(sess_str)

                rows = [
                    f"Coin: {coin.upper()} (S#{sess_idx})",
                    f"Chain: {chain_tag}",
                    f"To: {self._trunc_mid(to_addr, 7, 6)}",
                    f"Amt: {amt_str}",
                    "Fee: 0.00000000",
                ]
                if not self._prompt_virtual_oled_approval("Sign?", rows, to_addr):
                    return f"sign~{domain_path}~rejected#"

                preimage = f"{coin.upper()}|{to_addr}|{amt_str}".encode("utf-8")
                tx_digest = tcrypto.sha256(preimage)
                sig32 = tcrypto.nn251_sign_spend(priv_32, domain_path, sess_idx, tx_digest)
                return f"sign~{domain_path}~{base64.b64encode(sig32).decode('ascii')}#"

            # -------------------------------------------------------------
            # FAMILY 5: GPP (secp256r1|gpp|base58|<net>|<acct>[|<irr|2zr>])
            # -------------------------------------------------------------
            if curve == "secp256r1" and coin == "gpp":
                gpp_tok = path_parts[5].lower() if len(path_parts) >= 6 else "gpp"
                if gpp_tok not in ("gpp", "irr", "2zr"):
                    return f"sign~{domain_path}~err_coin#"

                fields = payload.split("|")
                if len(fields) != 6:
                    return f"sign~{domain_path}~err_fmt#"
                g_from, g_to_wire, recip_wire, compact_amt, order_id, utc_str = fields
                g_to = g_to_wire if g_to_wire else g_from

                comp_pub = tcrypto.hex_to_bytes(tcrypto.derive_compressed_pubkey("secp256r1", priv_32))
                from core.tallybox_builders import TxBuilderGpp
                ident = TxBuilderGpp.derive_tallybox_identity(comp_pub, False)
                sender_addr = ident[0]

                raw_b58 = recip_wire[1:] if recip_wire.startswith(".") else recip_wire
                md5_11 = hashlib.md5(raw_b58.encode("ascii")).hexdigest()[:11]
                wallet_to = f"boxB{md5_11}{raw_b58}"
                fmt_amt = f"{float(compact_amt):.8f}"

                rows = [
                    f"Coin: {gpp_tok.upper()}",
                    f"Chain: {chain_tag}",
                    f"To: {self._trunc_mid(wallet_to, 7, 6)}",
                    f"Amt: {fmt_amt}",
                    f"From: {g_from[:15]}",
                ]
                if not self._prompt_virtual_oled_approval("Sign?", rows, wallet_to):
                    return f"sign~{domain_path}~rejected#"

                tx_data = f"{g_from}~{g_to}~{sender_addr}~{wallet_to}~{gpp_tok.upper()}~{fmt_amt}~{order_id}~{utc_str}"
                sighash = tcrypto.sha256(tx_data.encode("utf-8"))
                der_sig = tcrypto.sign_digest_r1_der(priv_32, sighash)
                return f"sign~{domain_path}~{base64.b64encode(der_sig).decode('ascii')}#"

            # -------------------------------------------------------------
            # FAMILY 6: GENERAL (<curve>|general|base58|<net>|<acct>)
            # -------------------------------------------------------------
            if coin == "general" and edition == "base58" and curve in ("secp256k1", "secp256r1", "ed25519"):
                if not payload:
                    return f"sign~{domain_path}~err_fmt#"

                rows = [
                    f"Curve: {curve}",
                    "Domain: general",
                    f"Edition: {edition}",
                    f"Chain: {chain_tag}",
                    f"Msg: {payload[:16]}",
                ]
                if not self._prompt_virtual_oled_approval("Sign?", rows, payload):
                    return f"sign~{domain_path}~rejected#"

                digest = tcrypto.sha256(payload.encode("utf-8"))
                if curve == "secp256k1":
                    der = tcrypto.sign_digest_k1_der_sighash(priv_32, digest, 0x01)
                    raw64 = self._der_to_raw64(der[:-1])
                elif curve == "secp256r1":
                    der = tcrypto.sign_digest_r1_der(priv_32, digest)
                    raw64 = self._der_to_raw64(der)
                else:
                    raw64 = tcrypto.sign_message_ed25519(priv_32, digest)

                return f"sign~{domain_path}~{base64.b64encode(raw64).decode('ascii')}#"


            return f"sign~{domain_path}~err_coin#"
        except Exception as exc:
            return f"sign~{domain_path}~err_sign:{exc}#"

    def _handle_verify_command(self, curve: str, payload: str) -> str:
        if curve not in ("secp256k1", "secp256r1", "ed25519"):
            return "verify~err~curve#"
        parts = payload.split("|", 2)
        if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2]:
            return "verify~err~fmt#"

        pub_hex, sig_b64, raw_msg = parts[0].strip(), parts[1].strip(), parts[2]
        expected_len = 66 if curve in ("secp256k1", "secp256r1") else 64
        if len(pub_hex) != expected_len:
            return "verify~err~fmt#"

        try:
            pub_bytes = tcrypto.hex_to_bytes(pub_hex)
            sig_bytes = base64.b64decode(sig_b64)
            if len(sig_bytes) != 64:
                return "verify~err~fmt#"
            msg_sha256 = hashlib.sha256(raw_msg.encode("utf-8")).digest()
            if curve == "secp256k1":
                valid = tcrypto.k1_verify_raw(pub_bytes, msg_sha256, sig_bytes)
            elif curve == "secp256r1":
                valid = tcrypto.r1_verify_raw(pub_bytes, msg_sha256, sig_bytes)
            else:
                valid = tcrypto.ed25519_verify(pub_bytes, msg_sha256, sig_bytes)
        except Exception:
            return "verify~err~fmt#"

        if "|" in raw_msg:
            msg_part, stamp_part = raw_msg.rsplit("|", 1)
        else:
            msg_part = raw_msg
            stamp_part = "(SHA-256)" if len(raw_msg) == 64 else "None"

        rows = [
            f"Curve: {curve}",
            f"Pub: {pub_hex[:6]}..{pub_hex[-6:]}",
            f"Stamp: {stamp_part[:14]}",
            f"Msg: {msg_part[:16]}",
            "Verdict: Verified" if valid else "Verdict: Failed",
        ]
        self._prompt_virtual_oled_verify(rows, raw_msg)
        return f"verify~{curve}~{'valid' if valid else 'invalid'}#"
