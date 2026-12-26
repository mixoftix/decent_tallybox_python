#!/usr/bin/env python3
"""
Decent TallyBox Multi-Chain Wallet & Hardware Protocol Client
File: tallybox_wallet_3_0.py (Version 3.0)
Updated: 2026-12-24

Unifies Vault_XML (DSM-TSV3 software vault) and Vault_Hard (STM32 via HID/CDC)
behind a single wire-frame protocol across all 5 coin families, reading RPC/API
endpoints and GPP graph manifests dynamically from 'tallybox_wallet_endpoints.xml'.

Copyright (c) 2026 shahiN Noursalehi. All rights reserved.
Licensed for academic, research, and audit purposes only (see LICENSE).
Commercial use, execution, modification, or redistribution outside this repository is prohibited.

MixofTix Was Here!
by shahiN Noursalehi
"""

import os
import sys
import math
from dataclasses import dataclass
from datetime import datetime, timezone

import core.tallybox_crypto as tcrypto
import tallybox_entropy_3_0 as tentropy
import core.tallybox_signer as tsigner
import core.tallybox_network as tnet
import core.tallybox_builders as tbuild

if os.name == "nt":
    import msvcrt
    os.system("")

# =========================================================================
# --- 1. ANSI ENVIRONMENT TINTS, HEADER & ADDRESS HELPERS ---
# =========================================================================
ANSI_GREEN_BG = "\033[42;97;1m"             # Bright White text on Green background (Mainnet)
ANSI_YELLOW_BG = "\033[48;5;226;38;5;16m"   # Pitch-Black text on Bright Yellow background (Testnet)
ANSI_CYAN_BG = "\033[48;5;51;38;5;16m"      # Pitch-Black text on Bright Cyan background (Account # / Balance)
ANSI_BLUE_BG = "\033[48;5;27;97;1m"         # Bright White text on Deep Blue background (Vault_Hard)
ANSI_MAGENTA_BG = "\033[48;5;129;97;1m"     # Bright White text on Magenta background (Vault_XML)
ANSI_WHITE_BG = "\033[48;5;255;38;5;16m"    # Pitch-Black text on White background (Navigation Path / Options)
ANSI_ORANGE_BG = "\033[48;5;208;38;5;16m"   # Pitch-Black text on Orange background (Wallet Address)
ANSI_DIM = "\033[2m"
ANSI_RESET = "\033[0m"

@dataclass
class WalletSession:
    signer: tsigner.TallyWireSigner
    vault_type: str             # "XML" or "HARD" (fixed for entire session)
    account_index: int = 0
    is_testnet: bool = False    # False = Mainnet, True = Testnet
    exchange_source: str = "Auto"

def env_banner(is_testnet: bool) -> str:
    if is_testnet:
        return f"{ANSI_YELLOW_BG} TESTNET MODE {ANSI_RESET}"
    return f"{ANSI_GREEN_BG} MAINNET MODE {ANSI_RESET}"

def acct_banner(account_index: int) -> str:
    return f"{ANSI_CYAN_BG} Acct #{account_index} {ANSI_RESET}"

def signer_banner(sess: WalletSession) -> str:
    bg = ANSI_BLUE_BG if sess.vault_type == "HARD" else ANSI_MAGENTA_BG
    return f"{bg} {sess.signer.mode_label} {ANSI_RESET}"

def path_banner(nav_path: str) -> str:
    return f"{ANSI_WHITE_BG} {nav_path} {ANSI_RESET}"

def print_session_header(sess: WalletSession, nav_path: str) -> None:
    print("\n============================================================")
    print(f"  TallyBox Wallet v3.0  |  {env_banner(sess.is_testnet)}  |  {acct_banner(sess.account_index)}")
    print(f"  Active Signer: {signer_banner(sess)}")
    print(f"  Path: {path_banner(nav_path)}")
    print("============================================================")

def print_wallet_address(label: str, address: str) -> None:
    print(f"\n[ADDR] {label}: {ANSI_ORANGE_BG} {address} {ANSI_RESET}")

def fmt_bal(amount_text: str) -> str:
    return f"{ANSI_CYAN_BG} {amount_text} {ANSI_RESET}"

def save_offline_artifact(coin_upper: str, content: str) -> str:
    ts = datetime.now().strftime("%Y_%m_%d_%H_%M_%S")
    fname = f"offline_{coin_upper}_{ts}.txt"
    with open(fname, "w", encoding="utf-8") as f:
        f.write(content.strip() + "\n")
    return fname

def wire_get_pubkey(signer: tsigner.TallyWireSigner, curve_path: str) -> str:
    resp = signer.send_frame(f"pubkey~{curve_path}#", timeout_sec=15.0)
    parts = tsigner.split_wire_frame(resp)
    if parts[0] != "pubkey" or parts[2].lower().startswith("err") or not parts[2]:
        raise RuntimeError(f"Failed to read public key ({curve_path}): {resp}")
    return parts[2]

def wire_get_publock(signer: tsigner.TallyWireSigner, curve_path: str, session_idx: int) -> list:
    resp = signer.send_frame(f"publock~{curve_path}~{session_idx}#", timeout_sec=15.0)
    parts = tsigner.split_wire_frame(resp)
    if parts[0] != "publock" or parts[2].lower().startswith("err") or not parts[2]:
        raise RuntimeError(f"Failed to read session lock ({curve_path} #{session_idx}): {resp}")
    parsed = tbuild.TxBuilderZkl.parse_publock_payload(parts[2])
    return [parsed[0], parsed[1]]

def wire_sign_frame(signer: tsigner.TallyWireSigner, wire_frame: str) -> str:
    print(f"[WIRE >>] {wire_frame}")
    resp = signer.send_frame(wire_frame, timeout_sec=60.0)
    parts = tsigner.split_wire_frame(resp)
    payload = parts[2]

    if payload.lower().startswith("wait"):
        print(f"[OLED] Device state: {payload} -> Inspect TallySafe OLED & press [ACP] or [REJ]...")
        resp = signer.wait_next_frame(timeout_sec=60.0)
        parts = tsigner.split_wire_frame(resp)
        payload = parts[2]

    if payload.lower() == "rejected":
        raise RuntimeError("Transaction rejected by user on device/OLED [REJ].")
    if payload.lower().startswith("err") or not payload:
        raise RuntimeError(f"Signer error: {resp}")
    return payload

def wire_verify_frame(signer: tsigner.TallyWireSigner, wire_frame: str) -> str:
    print(f"[WIRE >>] {wire_frame}")
    resp = signer.send_frame(wire_frame, timeout_sec=60.0)
    parts = tsigner.split_wire_frame(resp)
    payload = parts[2]

    if payload.lower().startswith("wait"):
        print(f"[OLED] Device state: {payload} -> Inspect 'Sign Check' on TallySafe OLED & press [OK]...")
        resp = signer.wait_next_frame(timeout_sec=60.0)
        parts = tsigner.split_wire_frame(resp)
        payload = parts[2]

    if payload.lower().startswith("err") or not payload:
        raise RuntimeError(f"Verifier error: {resp}")
    return payload

# =========================================================================
# --- 2. SESSION-LOCKED VAULT INITIALIZATION (XML vs. HARD) ---
# =========================================================================
def init_vault_session() -> WalletSession | None:
    print("\n============================================================")
    print("  TallyBox Multi-Chain Wallet v3.0 (Unified Wire Protocol)")
    print("  Note: Vault source is locked per session (quit to switch).")
    print("============================================================")
    print(f"{path_banner('1)')} Vault_XML  (DSM-TSV3 Encrypted Local XML File)")
    print(f"{path_banner('2)')} Vault_Hard (STM32 TallySafe / TallyGate via HID or CDC)")
    print("----------------------------")
    print(f"{path_banner('3)')} Quit")

    vchoice = input("\nSelect Vault Source (1, 2, or 3): ").strip().lower()
    while vchoice not in ("1", "2", "3", "q", "quit", "exit"):
        vchoice = input("Invalid choice. Enter 1, 2, or 3: ").strip().lower()

    if vchoice in ("3", "q", "quit", "exit"):
        return None

    signer: tsigner.TallyWireSigner | None = None
    vault_type = "XML"

    if vchoice == "1":
        vault_type = "XML"
        try:
            ctx = tentropy._load_and_unlock_xml()
        except tentropy.BackToMenu:
            return None
        if not ctx:
            return None
        signer = tsigner.SoftwareXmlVaultSigner(ctx, auto_approve=False)
        pong = signer.send_frame("PING#")
        huid = signer.send_frame("HUID#")
        print(f"[OK] {signer.mode_label} | {pong} | {huid}")
    else:
        vault_type = "HARD"
        print("\nSelect Hardware Transport:")
        print(f"{path_banner('1)')} Custom HID (VID:0x0483 PID:0x5740/0x5741 — Default)")
        print(f"{path_banner('2)')} USB CDC Serial COM Port")
        tchoice = input("Select transport (1 or 2, default 1): ").strip() or "1"

        if tchoice == "2":
            ports = tsigner.HardwareVaultSigner.enumerate_cdc_ports()
            if not ports:
                raise RuntimeError("No serial COM ports detected.")
            print("\nAvailable COM Ports:")
            for idx, p in enumerate(ports, 1):
                print(f"  [{idx}] {p}")
            p_in = input(f"Select port (1..{len(ports)}, default 1): ").strip() or "1"
            p_idx = int(p_in) - 1
            if not (0 <= p_idx < len(ports)):
                raise ValueError("Invalid COM port selection.")
            baud_in = input("Baudrate (115200 or 9600, default 115200): ").strip() or "115200"
            signer = tsigner.HardwareVaultSigner("CDC", ports[p_idx], baudrate=int(baud_in))
        else:
            hids = tsigner.HardwareVaultSigner.enumerate_hid_devices()
            if not hids:
                raise RuntimeError("No TallySafe (0x5741) or TallyGate (0x5740) Custom HID interface found.")
            print("\nDetected TallySafe HID Interfaces:")
            for idx, hinfo in enumerate(hids, 1):
                pid = hinfo.get("product_id", 0)
                pname = tsigner.TALLY_USB_PIDS.get(pid, "TallySafe HID")
                print(f"  [{idx}] {pname} (VID:0x0483, PID:0x{pid:04X})")
            h_in = input(f"Select HID interface (1..{len(hids)}, default 1): ").strip() or "1"
            h_idx = int(h_in) - 1
            if not (0 <= h_idx < len(hids)):
                raise ValueError("Invalid HID interface selection.")
            signer = tsigner.HardwareVaultSigner("HID", hids[h_idx])

        pong = signer.send_frame("PING#", timeout_sec=3.0)
        huid = signer.send_frame("HUID#", timeout_sec=3.0)
        print(f"[OK] Connected: {signer.mode_label} | {pong} | {huid}")

    acct_str = input("\nEnter Wallet Account # (default 0): ").strip()
    acct_idx = int(acct_str) if acct_str.isdigit() else 0

    if vault_type == "XML":
        opt_main = "[1] Mainnet"
        opt_test = f"{ANSI_YELLOW_BG} [2] Testnet (Default) {ANSI_RESET}"
        net_str = input(f"Select Network — {opt_main} or {opt_test}: ").strip()
        is_test = (net_str != "1")
    else:
        opt_main = f"{ANSI_GREEN_BG} [1] Mainnet (Default) {ANSI_RESET}"
        opt_test = "[2] Testnet"
        net_str = input(f"Select Network — {opt_main} or {opt_test}: ").strip()
        is_test = (net_str == "2")

    if is_test:
        print(f"\n{env_banner(True)} Warning: Testnet active. Verify addresses & faucet funds before signing.")

    return WalletSession(
        signer=signer,
        vault_type=vault_type,
        account_index=acct_idx,
        is_testnet=is_test,
    )
# =========================================================================
# --- 3. FAMILY 1: UTXO (BTC / LTC — BIP-143 NATIVE SEGWIT) ---
# =========================================================================
def workflow_family_utxo(sess: WalletSession) -> None:
    coins = ["btc", "ltc"]
    while True:
        net_label = "Testnet" if sess.is_testnet else "Mainnet"
        print_session_header(sess, "Main / UTXO")
        for i, c in enumerate(coins, 1):
            print(f"{path_banner(str(i) + ')')} {c.upper()}")
        print("----------------------------")
        print(f"{path_banner('0)')} Back to Main")

        choice = input("Select Asset: ").strip().lower()
        if choice in ("0", "b", "back"):
            return
        if choice in ("1", "btc"):
            coin = "btc"
        elif choice in ("2", "ltc"):
            coin = "ltc"
        else:
            print("[ERR] Invalid selection.")
            continue

        path = f"secp256k1|{coin}|segwit|{'testnet' if sess.is_testnet else 'mainnet'}|{sess.account_index}"
        pub_hex = wire_get_pubkey(sess.signer, path)
        comp_pub33 = tcrypto.hex_to_bytes(pub_hex)
        pkh20 = tcrypto.hash160(comp_pub33)
        hrp = {("btc", False): "bc", ("btc", True): "tb", ("ltc", False): "ltc", ("ltc", True): "tltc"}[(coin, sess.is_testnet)]
        my_addr = tcrypto.encode_segwit_address(hrp, pkh20)

        while True:
            print_session_header(sess, f"Main / UTXO / {coin.upper()}")
            print_wallet_address(f"{coin.upper()} {net_label} (#{sess.account_index})", my_addr)
            print("\nNext Steps:")
            print(f"{path_banner('1)')} Fetch Balance, UTXOs & Live Fees")
            print(f"{path_banner('2)')} Sign & Broadcast New Transaction")
            print("----------------------------")
            print(f"{path_banner('0)')} Back to Asset List")
            act = input("Select Option: ").strip()

            if act == "0":
                break
            elif act == "1":
                utxos, total_sat, fees = tnet.fetch_utxos_and_fees(coin, sess.is_testnet, my_addr)
                bal_lbl = f"{total_sat / 1e8:.8f} {coin.upper()}"
                print(f"\n[BAL ] {fmt_bal(bal_lbl)} ({total_sat:,} sat across {len(utxos)} UTXO)")
                print(f"[FEES] Eco={fees.economy} | Std={fees.standard} | Fast={fees.priority} sat/vB")
                for idx, u in enumerate(utxos, 1):
                    st = "Confirmed" if u.confirmed else "Mempool"
                    print(f"  [{idx}] {u.value_sat:>10,} sat | {u.txid}:{u.vout} [{st}]")
            elif act == "2":
                utxos, total_sat, fees = tnet.fetch_utxos_and_fees(coin, sess.is_testnet, my_addr)
                bal_lbl = f"{total_sat / 1e8:.8f} {coin.upper()}"
                print(f"\n[BAL ] {fmt_bal(bal_lbl)} ({total_sat:,} sat across {len(utxos)} UTXO)")
                print(f"[FEES] Eco={fees.economy} | Std={fees.standard} | Fast={fees.priority} sat/vB")
                if not utxos:
                    print("[INFO] No unspent UTXOs available to spend.")
                    continue

                for idx, u in enumerate(utxos, 1):
                    st = "Confirmed" if u.confirmed else "Mempool"
                    print(f"  [{idx}] {u.value_sat:>10,} sat | {u.txid}:{u.vout} [{st}]")

                sel_raw = input("\nSelect 1..3 UTXO numbers comma-separated (default 1): ").strip() or "1"
                chosen_indices = [int(x.strip()) - 1 for x in sel_raw.split(",") if x.strip().isdigit()]
                chosen_utxos = [utxos[i] for i in chosen_indices if 0 <= i < len(utxos)][:3]
                if not chosen_utxos:
                    print("[ERR] No valid UTXOs selected.")
                    continue

                total_in = sum(u.value_sat for u in chosen_utxos)
                to_addr = input(f"Recipient {coin.upper()} address ({hrp}1...): ").strip()
                amt_coin = float(input(f"Send amount ({coin.upper()}): ").strip())
                out_sat = int(round(amt_coin * 1e8))

                tier = input(f"Fee speed [1=Eco({fees.economy}), 2=Std({fees.standard}), 3=Fast({fees.priority})] (default 2): ").strip() or "2"
                rate = fees.economy if tier == "1" else (fees.priority if tier == "3" else fees.standard)
                est_fee, vbytes, _ = tnet.calculate_utxo_fee(len(chosen_utxos), total_in, out_sat, rate)

                fee_override = input(f"Fee in satoshis (default {est_fee} sat @ {rate} sat/vB, {vbytes} vB): ").strip()
                fee_sat = int(fee_override) if fee_override.isdigit() else est_fee

                change_sat = total_in - out_sat - fee_sat if total_in >= (out_sat + fee_sat) else 0
                dust_burned = 0 < change_sat < 546
                eff_fee = (fee_sat + change_sat) if dust_burned else fee_sat
                actual_change = 0 if dust_burned else change_sat

                print("\n--- UTXO Input & Output Summary ---")
                for idx, u in enumerate(chosen_utxos, 1):
                    print(f"  Input #{idx} : {u.txid}:{u.vout} ({u.value_sat:,} sat)")
                print(f"  Change   : {actual_change / 1e8:.8f} {coin.upper()} ({actual_change:,} sat)")
                print(f"  OLED -> Amt: {out_sat / 1e8:.8f} {coin.upper()} ({out_sat:,} sat) | Fee: {eff_fee / 1e8:.8f} {coin.upper()} ({eff_fee:,} sat)")

                req = tbuild.TxRequestUtxo(
                    coin_tag=coin,
                    is_testnet=sess.is_testnet,
                    account_index=sess.account_index,
                    inputs=[tbuild.TxInputUtxo(u.txid, u.vout, u.value_sat) for u in chosen_utxos],
                    to_address=to_addr,
                    out_sat=out_sat,
                    fee_sat=fee_sat,
                )

                sig_csv = wire_sign_frame(sess.signer, req.to_wire_frame())
                res = tbuild.TxBuilderUtxo.verify_and_assemble_signed_tx(req, pub_hex, sig_csv)
                fname = save_offline_artifact(coin.upper(), res.raw_signed_tx_hex)

                print("\n================ UTXO VERIFIED OK ================")
                print(f"  TxId      : {res.txid_hex}")
                print(f"  Change    : {res.change_sat:,} sat")
                print(f"  Saved To  : {fname}")
                print(f"  Raw Hex   : {res.raw_signed_tx_hex[:72]}...")
                print("==================================================")

                bcast = input("Broadcast UTXO transaction now? (y/N): ").strip().lower()
                if bcast in ("y", "yes"):
                    br = tnet.broadcast_utxo(coin, sess.is_testnet, res.raw_signed_tx_hex)
                    print(f"[BROADCAST {'OK' if br.success else 'FAIL'}] ({br.endpoint_used}) -> {br.txid_or_response}")
            else:
                print("[ERR] Invalid option.")
# =========================================================================
# --- 4. FAMILY 2: EVM (ETH / BNB EIP-1559 & ETC LEGACY EIP-155) ---
# =========================================================================
def workflow_family_evm(sess: WalletSession) -> None:
    coins = ["eth", "bnb", "etc"]
    chain_presets = {
        ("eth", False): 1, ("eth", True): 11155111,
        ("bnb", False): 56, ("bnb", True): 97,
        ("etc", False): 61, ("etc", True): 63,
    }
    while True:
        net_label = "Testnet" if sess.is_testnet else "Mainnet"
        print_session_header(sess, "Main / EVM")
        for i, c in enumerate(coins, 1):
            print(f"{path_banner(str(i) + ')')} {c.upper()}")
        print("----------------------------")
        print(f"{path_banner('0)')} Back to Main")

        choice = input("Select Asset: ").strip().lower()
        if choice in ("0", "b", "back"):
            return
        if choice in ("1", "eth"):
            coin = "eth"
        elif choice in ("2", "bnb"):
            coin = "bnb"
        elif choice in ("3", "etc"):
            coin = "etc"
        else:
            print("[ERR] Invalid selection.")
            continue

        chain_id = chain_presets[(coin, sess.is_testnet)]
        path = f"secp256k1|{coin}|base58|{'testnet' if sess.is_testnet else 'mainnet'}|{sess.account_index}"
        pub_hex = wire_get_pubkey(sess.signer, path)
        my_addr = tcrypto.k1_derive_ethereum_address(tcrypto.hex_to_bytes(pub_hex))

        while True:
            print_session_header(sess, f"Main / EVM / {coin.upper()}")
            print_wallet_address(f"{coin.upper()} {net_label} (Chain {chain_id}, #{sess.account_index})", my_addr)
            print("\nNext Steps:")
            print(f"{path_banner('1)')} Fetch Balance, Nonce & Live Gas")
            print(f"{path_banner('2)')} Sign & Broadcast New Transaction")
            print("----------------------------")
            print(f"{path_banner('0)')} Back to Asset List")
            act = input("Select Option: ").strip()

            if act == "0":
                break
            elif act == "1":
                nonce, bal_wei, fees = tnet.fetch_evm_account_and_fees(coin, sess.is_testnet, my_addr)
                bal_lbl = f"{bal_wei / 1e18:.8f} {coin.upper()}"
                print(f"\n[BAL ] {fmt_bal(bal_lbl)} ({bal_wei:,} wei) | Nonce: {nonce}")
                print(f"[GAS ] Eco={fees.eco_max_fee}g | Std={fees.std_max_fee}g | Fast={fees.pri_max_fee}g")
            elif act == "2":
                nonce, bal_wei, fees = tnet.fetch_evm_account_and_fees(coin, sess.is_testnet, my_addr)
                bal_lbl = f"{bal_wei / 1e18:.8f} {coin.upper()}"
                print(f"\n[BAL ] {fmt_bal(bal_lbl)} ({bal_wei:,} wei) | Nonce: {nonce}")
                print(f"[GAS ] Eco={fees.eco_max_fee}g | Std={fees.std_max_fee}g | Fast={fees.pri_max_fee}g")

                to_addr = input(f"\nRecipient {coin.upper()} address (0x...): ").strip()
                if not to_addr:
                    continue
                amt_coin = float(input(f"Send amount ({coin.upper()}): ").strip())
                if not (amt_coin > 0):
                    print("[ERR] Send amount must be greater than zero.")
                    continue
                val_wei = int(round(amt_coin * 1e18))

                tier = input("Gas speed [1=Eco, 2=Std, 3=Fast] (default 2): ").strip() or "2"
                if tier == "1":
                    max_gwei, prio_gwei = math.ceil(fees.eco_max_fee), math.ceil(fees.eco_prio_fee)
                elif tier == "3":
                    max_gwei, prio_gwei = math.ceil(fees.pri_max_fee), math.ceil(fees.pri_prio_fee)
                else:
                    max_gwei, prio_gwei = math.ceil(fees.std_max_fee), math.ceil(fees.std_prio_fee)

                gas_in = input("Gas Limit (default 21000): ").strip()
                gas_lim = int(gas_in) if gas_in.isdigit() else 21000

                max_fee_wei = max_gwei * 1_000_000_000
                total_required_wei = val_wei + (max_fee_wei * gas_lim)
                if bal_wei < total_required_wei:
                    print(
                        f"[ERR] Insufficient {coin.upper()} balance: "
                        f"have {bal_wei / 1e18:.8f} {coin.upper()}, "
                        f"need {total_required_wei / 1e18:.8f} {coin.upper()} (amount + max gas)."
                    )
                    continue

                print(f"[NONCE] Auto-synced Account Nonce : {nonce}")
                print(f"  OLED -> Amt: {amt_coin:.8f} {coin.upper()} ({val_wei:,} wei) | Max Fee: {(max_fee_wei * gas_lim) / 1e18:.8f} {coin.upper()}")

                req = tbuild.TxRequestEvm(
                    coin_tag=coin,
                    is_testnet=sess.is_testnet,
                    account_index=sess.account_index,
                    chain_id=chain_id,
                    nonce=nonce,
                    to_address=to_addr,
                    value_wei=val_wei,
                    max_fee_per_gas_wei=max_fee_wei,
                    max_priority_fee_per_gas_wei=prio_gwei * 1_000_000_000,
                    gas_limit=gas_lim,
                )

                sig_b64 = wire_sign_frame(sess.signer, req.to_wire_frame())
                res = tbuild.TxBuilderEvm.verify_and_assemble_signed_tx(req, pub_hex, sig_b64)
                fname = save_offline_artifact(coin.upper(), res.raw_signed_tx_hex)

                print("\n================ EVM VERIFIED OK ================")
                print(f"  Nonce     : {nonce}")
                print(f"  TxHash    : {res.tx_hash_hex}")
                print(f"  yParity v : {res.y_parity}")
                print(f"  Saved To  : {fname}")
                print(f"  Raw Hex   : {res.raw_signed_tx_hex[:72]}...")
                print("=================================================")

                bcast = input("Broadcast EVM transaction now? (y/N): ").strip().lower()
                if bcast in ("y", "yes"):
                    br = tnet.broadcast_evm(coin, sess.is_testnet, res.raw_signed_tx_hex)
                    print(f"[BROADCAST {'OK' if br.success else 'FAIL'}] ({br.endpoint_used}) -> {br.txid_or_response}")
            else:
                print("[ERR] Invalid option.")
# =========================================================================
# --- 5. FAMILY 3: SOLANA (SOL & SPL USDC / EURC / USDT) ---
# =========================================================================
def workflow_family_sol(sess: WalletSession) -> None:
    assets = ["sol", "usdc", "eurc", "usdt"]
    while True:
        net_label = "Testnet" if sess.is_testnet else "Mainnet"
        net_code = "testnet" if sess.is_testnet else "mainnet"
        print_session_header(sess, "Main / SOL")
        for i, a in enumerate(assets, 1):
            print(f"{path_banner(str(i) + ')')} {a.upper()}")
        print("----------------------------")
        print(f"{path_banner('0)')} Back to Main")

        choice = input("Select Asset: ").strip().lower()
        if choice in ("0", "b", "back"):
            return
        if choice in ("1", "sol"):
            tag = "sol"
        elif choice in ("2", "usdc"):
            tag = "usdc"
        elif choice in ("3", "eurc"):
            tag = "eurc"
        elif choice in ("4", "usdt"):
            tag = "usdt"
        else:
            print("[ERR] Invalid selection.")
            continue

        spl_tok = tbuild.TxBuilderSol.try_get_spl_token(tag)
        pub_path = f"ed25519|sol|base58|{net_code}|{sess.account_index}" if tag == "sol" else f"ed25519|sol|base58|{net_code}|{sess.account_index}|{tag}"
        pub_hex = wire_get_pubkey(sess.signer, pub_path)
        my_addr = tcrypto.base58_encode(tcrypto.hex_to_bytes(pub_hex))

        while True:
            print_session_header(sess, f"Main / SOL / {tag.upper()}")
            print_wallet_address(f"{tag.upper()} Solana-{net_label} (#{sess.account_index})", my_addr)
            print("\nNext Steps:")
            print(f"{path_banner('1)')} Fetch Balance, Blockhash & ATA Status")
            print(f"{path_banner('2)')} Sign & Broadcast New Transaction")
            print("----------------------------")
            print(f"{path_banner('0)')} Back to Asset List")
            act = input("Select Option: ").strip()

            if act == "0":
                break
            elif act == "1":
                lamports, latest_bh = tnet.fetch_sol_account_and_blockhash(sess.is_testnet, my_addr)
                sol_lbl = f"{lamports / 1e9:.8f} SOL"
                if spl_tok:
                    mint_b58 = spl_tok.devnet_mint_b58 if sess.is_testnet else spl_tok.mainnet_mint_b58
                    src_ata = tbuild.TxBuilderSol.derive_ata_address_b58(my_addr, mint_b58)
                    exists, raw_u, ui_s = tnet.fetch_sol_spl_token_balance(sess.is_testnet, src_ata)
                    tok_lbl = f"{ui_s} {spl_tok.label}" if exists else f"0.000000 {spl_tok.label}"
                    ata_note = f"{fmt_bal(tok_lbl)} ({raw_u} units)" if exists else f"{fmt_bal(tok_lbl)} (ATA Not Initialized)"
                    print(f"\n[BAL ] {ata_note} | Native: {fmt_bal(sol_lbl)}")
                else:
                    print(f"\n[BAL ] {fmt_bal(sol_lbl)} ({lamports:,} lamports)")
                print(f"[HASH] Latest Finalized Blockhash: {latest_bh}")
            elif act == "2":
                lamports, _ = tnet.fetch_sol_account_and_blockhash(sess.is_testnet, my_addr)
                sol_lbl = f"{lamports / 1e9:.8f} SOL"
                src_raw_units = 0
                if spl_tok:
                    mint_b58 = spl_tok.devnet_mint_b58 if sess.is_testnet else spl_tok.mainnet_mint_b58
                    src_ata = tbuild.TxBuilderSol.derive_ata_address_b58(my_addr, mint_b58)
                    exists, src_raw_units, ui_s = tnet.fetch_sol_spl_token_balance(sess.is_testnet, src_ata)
                    tok_lbl = f"{ui_s} {spl_tok.label}" if exists else f"0.000000 {spl_tok.label}"
                    print(f"\n[BAL ] {fmt_bal(tok_lbl)} ({src_raw_units:,} units) | Native: {fmt_bal(sol_lbl)}")
                    if not exists or src_raw_units == 0:
                        print(f"[ERR] Insufficient {spl_tok.label} balance (0 units).")
                        continue
                else:
                    print(f"\n[BAL ] {fmt_bal(sol_lbl)} ({lamports:,} lamports)")

                to_addr = input("\nRecipient Solana Base58 address: ").strip()
                if not to_addr:
                    continue
                amt_val = float(input(f"Send amount ({tag.upper()}): ").strip())
                if not (amt_val > 0):
                    print("[ERR] Send amount must be greater than zero.")
                    continue
                fee_lamports = 5000

                if spl_tok:
                    requested_raw = int(round(amt_val * (10 ** spl_tok.decimals)))
                    if src_raw_units < requested_raw:
                        print(f"[ERR] Insufficient {spl_tok.label} balance: have {src_raw_units / (10 ** spl_tok.decimals):.6f}, tried to send {amt_val:.6f}.")
                        continue

                    mint_b58 = spl_tok.devnet_mint_b58 if sess.is_testnet else spl_tok.mainnet_mint_b58
                    dst_ata = tbuild.TxBuilderSol.derive_ata_address_b58(to_addr, mint_b58)
                    dst_exists, _, _ = tnet.fetch_sol_spl_token_balance(sess.is_testnet, dst_ata)
                    if not dst_exists:
                        sol_q = tnet.fetch_coin_exchange_quote("sol", sess.exchange_source)
                        sol_rate = sol_q.price_usdc if (tag == "usdc" and sol_q.price_usdc > 0) else sol_q.price_usdt
                        if not (sol_rate > 0):
                            raise RuntimeError("Unable to fetch SOL rate to calculate recipient ATA activation rent.")
                        rent_sol = tbuild.TxBuilderSol.ATA_RENT_LAMPORTS / 1e9
                        deduct_tok = round(rent_sol * sol_rate, spl_tok.decimals)
                        print(f"[WARN] Brand-new recipient wallet (ATA not active). Activation requires ~{deduct_tok:.6f} {spl_tok.label} ({rent_sol:.8f} SOL).")
                        if not (amt_val > deduct_tok):
                            print(f"[ERR] Amount {amt_val} {spl_tok.label} is too small to cover ATA rent deduction.")
                            continue
                        ok_deduct = input(f"Deduct {deduct_tok:.6f} {spl_tok.label} and send net {(amt_val - deduct_tok):.6f}? (y/N): ").strip().lower()
                        if ok_deduct not in ("y", "yes"):
                            continue
                        amt_val -= deduct_tok
                        fee_lamports = 5000 + tbuild.TxBuilderSol.ATA_RENT_LAMPORTS

                    if lamports < fee_lamports:
                        print(f"[ERR] Insufficient native SOL for fee: have {lamports:,} lamports, need {fee_lamports:,} lamports.")
                        continue

                    raw_amount = int(round(amt_val * (10 ** spl_tok.decimals)))
                    ata_flag = " @" if fee_lamports >= tbuild.TxBuilderSol.ATA_RENT_LAMPORTS else ""
                    oled_line = f"OLED -> Amt: {amt_val:.6f} {spl_tok.label} ({raw_amount:,} units) | Fee: {fee_lamports / 1e9:.8f} SOL ({fee_lamports:,} lamports){ata_flag}"
                else:
                    raw_amount = int(round(amt_val * 1e9))
                    if lamports < (raw_amount + fee_lamports):
                        print(
                            f"[ERR] Insufficient SOL balance: have {lamports / 1e9:.8f} SOL ({lamports:,} lamports), "
                            f"need {(raw_amount + fee_lamports) / 1e9:.8f} SOL ({raw_amount + fee_lamports:,} lamports)."
                        )
                        continue
                    oled_line = f"OLED -> Amt: {amt_val:.8f} SOL ({raw_amount:,} lamports) | Fee: {fee_lamports / 1e9:.8f} SOL ({fee_lamports:,} lamports)"

                # Re-fetch fresh blockhash right before device signing (mirrors C# Step 3/5)
                _, fresh_bh = tnet.fetch_sol_account_and_blockhash(sess.is_testnet, my_addr)
                print(f"\n[HASH] Auto-synced Fresh Blockhash : {fresh_bh}")
                print(f"  {oled_line}")

                req = tbuild.TxRequestSol(
                    coin_tag=tag,
                    is_testnet=sess.is_testnet,
                    account_index=sess.account_index,
                    to_address_b58=to_addr,
                    raw_amount=raw_amount,
                    fee_lamports=fee_lamports,
                    recent_blockhash_b58=fresh_bh,
                )

                sig_b64 = wire_sign_frame(sess.signer, req.to_wire_frame())
                res = tbuild.TxBuilderSol.verify_and_assemble_signed_tx(req, pub_hex, sig_b64)
                fname = save_offline_artifact(tag.upper(), res.raw_signed_tx_b64)

                print(f"\n================ {res.coin_label} VERIFIED OK ================")
                print(f"  Blockhash : {fresh_bh}")
                print(f"  Sig (B58) : {res.signature_b58}")
                print(f"  Saved To  : {fname}")
                print(f"  Wire B64  : {res.raw_signed_tx_b64[:72]}...")
                print("=================================================")

                bcast = input("Broadcast Solana transaction now? (y/N): ").strip().lower()
                if bcast in ("y", "yes"):
                    br = tnet.broadcast_sol(sess.is_testnet, res.raw_signed_tx_b64)
                    print(f"[BROADCAST {'OK' if br.success else 'FAIL'}] ({br.endpoint_used}) -> {br.txid_or_response}")
            else:
                print("[ERR] Invalid option.")
# =========================================================================
# --- 6. FAMILY 4: ZKL (AZM — NNMOD251 | ZKLOCK168) ---
# =========================================================================
def workflow_family_zkl(sess: WalletSession) -> None:
    while True:
        print_session_header(sess, "Main / ZKL")
        print(f"{path_banner('1)')} AZM")
        print("----------------------------")
        print(f"{path_banner('0)')} Back to Main")

        choice = input("Select Asset: ").strip().lower()
        if choice in ("0", "b", "back"):
            return
        if choice not in ("1", "azm"):
            print("[ERR] Invalid selection.")
            continue

        sess_in = input("Enter Session # (default 0): ").strip()
        session_idx = int(sess_in) if sess_in.isdigit() else 0

        req_probe = tbuild.TxRequestZkl(
            coin_tag="azm",
            is_testnet=sess.is_testnet,
            account_index=sess.account_index,
            session_index=session_idx,
        )
        lock_res = wire_get_publock(sess.signer, req_probe.get_curve_path(), session_idx)
        echoed_s, spent_lock = lock_res[0], lock_res[1]

        while True:
            print_session_header(sess, f"Main / ZKL / AZM (S#{session_idx})")
            print_wallet_address(f"AZM Session Lock A_{echoed_s}", spent_lock)
            print("\nNext Steps:")
            print(f"{path_banner('1)')} Preview Next Rotated Change Lock (A_{{n+1}})")
            print(f"{path_banner('2)')} Sign Zero-Fee ZK-Lock Spend")
            print("----------------------------")
            print(f"{path_banner('0)')} Back to Asset List")
            act = input("Select Option: ").strip()

            if act == "0":
                break
            elif act == "1":
                next_res = wire_get_publock(sess.signer, req_probe.get_curve_path(), session_idx + 1)
                print_wallet_address(f"Next Change Lock A_{session_idx + 1}", next_res[1])
            elif act == "2":
                next_res = wire_get_publock(sess.signer, req_probe.get_curve_path(), session_idx + 1)
                next_lock = next_res[1]
                to_addr = input("\nRecipient AZM Lock / Address: ").strip()
                if not to_addr:
                    continue
                amt_val = float(input("Send amount (AZM): ").strip())

                req = tbuild.TxRequestZkl(
                    coin_tag="azm",
                    is_testnet=sess.is_testnet,
                    account_index=sess.account_index,
                    session_index=session_idx,
                    to_address=to_addr,
                    amount=amt_val,
                )
                sig_b64 = wire_sign_frame(sess.signer, req.to_sign_wire_frame())
                res = tbuild.TxBuilderZkl.assemble_signed_spend(req, spent_lock, next_lock, sig_b64)
                parcel_txt = (
                    f"path={res.curve_path}\nsession={res.burned_session_index}\n"
                    f"spent_lock={res.spent_lock_hex}\nnext_lock={res.next_change_lock_hex}\n"
                    f"tx_digest={res.tx_digest_hex}\nsig_b64={res.signature_b64}\n"
                )
                fname = save_offline_artifact("AZM", parcel_txt)

                print("\n================ AZM ZK-LOCK VERIFIED ================")
                print(f"  Burned Session : #{res.burned_session_index} -> Next #{res.burned_session_index + 1}")
                print(f"  Tx Digest (x)  : {res.tx_digest_hex}")
                print(f"  the_sign (B64) : {res.signature_b64}")
                print(f"  Saved To       : {fname}")
                print("======================================================")
            else:
                print("[ERR] Invalid option.")

# =========================================================================
# --- 7. FAMILY 5: GPP (GPP / 2ZR / IRR — SECP256R1 DAG PARCEL) ---
# =========================================================================
def workflow_family_gpp(sess: WalletSession) -> None:
    coins = ["gpp", "2zr", "irr"]
    net_code = "testnet" if sess.is_testnet else "mainnet"
    base_path = f"secp256r1|gpp|base58|{net_code}|{sess.account_index}"
    pub_hex = wire_get_pubkey(sess.signer, base_path)
    ident = tbuild.TxBuilderGpp.derive_tallybox_identity(tcrypto.hex_to_bytes(pub_hex), sess.is_testnet)
    my_addr = ident[0]

    while True:
        print_session_header(sess, "Main / GPP")
        print_wallet_address(f"GPP Unified (#{sess.account_index})", my_addr)
        for i, c in enumerate(coins, 1):
            print(f"{path_banner(str(i) + ')')} {c.upper()}")
        print("----------------------------")
        print(f"{path_banner('0)')} Back to Main")

        choice = input("Select Asset: ").strip().lower()
        if choice in ("0", "b", "back"):
            return
        if choice in ("1", "gpp"):
            coin = "gpp"
        elif choice in ("2", "2zr"):
            coin = "2zr"
        elif choice in ("3", "irr"):
            coin = "irr"
        else:
            print("[ERR] Invalid selection.")
            continue

        while True:
            graphs = tnet.get_available_gpp_graphs(sess.is_testnet, coin)
            print_session_header(sess, f"Main / GPP / {coin.upper()}")
            print_wallet_address(f"{coin.upper()} (#{sess.account_index})", my_addr)

            if not graphs:
                print(f"\n[INFO] No graph domains configured for {coin.upper()} on {'Testnet' if sess.is_testnet else 'Mainnet'} in tallybox_wallet_endpoints.xml.")
                input("Press Enter to go back...")
                break

            print("\nNext Steps:")
            print(f"{path_banner('1)')} Fetch Balances & Ledger History")
            print(f"{path_banner('2)')} Sign & Broadcast Transfer Parcel")
            print("----------------------------")
            print(f"{path_banner('0)')} Back to Asset List")
            act = input("Select Option: ").strip()

            if act == "0":
                break
            elif act in ("1", "2"):
                print(f"\nSupported Graph Domains for {coin.upper()}:")
                for idx, g in enumerate(graphs, 1):
                    tok_lbl = ",".join(g["tokens"])
                    print(f"  {path_banner(str(idx) + ')')} {g['zone']} — {g['domain']} [{tok_lbl}]")
                g_from_in = input(f"Select Graph From (1..{len(graphs)}, default 1): ").strip() or "1"
                sel_from = graphs[max(0, min(len(graphs) - 1, int(g_from_in) - 1))]
                g_from = sel_from["domain"]
                proto = sel_from.get("protocol", "https")

                if act == "1":
                    bals = tnet.fetch_gpp_balances(g_from, my_addr, protocol=proto)
                    print(f"\n=== Balances on {g_from} ({sel_from['zone']}) ===")
                    for sym, val in (bals.items() or [(coin.upper(), "0.00000000")]):
                        print(f"  {sym:>4} : {fmt_bal(val)}")
                    cur_bal, txns = tnet.fetch_gpp_history_detail(g_from, my_addr, coin.upper(), protocol=proto)
                    print(f"\n=== Latest {coin.upper()} History (Balance: {fmt_bal(cur_bal)}) ===")
                    for i, tx in enumerate(txns[:10], 1):
                        print(f"  {i:2d}. Type={tx['tnx_type']} | ID={tx['tnx_id']} | Amt={tx['currency_amount']} | Left={tx['left_amount']}")
                else:
                    g_to_in = input(f"Select Graph To (1..{len(graphs)}, default {g_from_in}): ").strip() or g_from_in
                    sel_to = graphs[max(0, min(len(graphs) - 1, int(g_to_in) - 1))]
                    g_to = sel_to["domain"]

                    wallet_to = input("Recipient Wallet (boxB...): ").strip()
                    amt_val = float(input(f"Amount ({coin.upper()}): ").strip())
                    order_id = input("Optional Order ID (or Enter): ").strip()

                    req = tbuild.TxRequestGpp(
                        coin_tag=coin,
                        is_testnet=sess.is_testnet,
                        account_index=sess.account_index,
                        graph_from=g_from,
                        graph_to=g_to,
                        wallet_to=wallet_to,
                        amount=amt_val,
                        order_id=order_id,
                    )
                    sig_b64 = wire_sign_frame(sess.signer, req.to_wire_frame())
                    res = tbuild.TxBuilderGpp.verify_and_assemble_signed_tx(req, pub_hex, sig_b64)
                    fname = save_offline_artifact(coin.upper(), res.broadcast_order_csv)

                    print("\n================ GPP VERIFIED OK =================")
                    print(f"  Sender    : {res.sender_address}")
                    print(f"  Sighash   : {res.sighash_hex}")
                    print(f"  Saved To  : {fname}")
                    print("==================================================")

                    bcast = input("Broadcast GPP parcel now? (y/N): ").strip().lower()
                    if bcast in ("y", "yes"):
                        br = tnet.broadcast_gpp(res.broadcast_order_csv, is_testnet=sess.is_testnet, protocol=proto, custom_ods_host=sel_from.get("ods_host", ""))
                        print(f"[BROADCAST {'OK' if br.success else 'FAIL'}] ({br.endpoint_used}) -> {br.txid_or_response}")
            else:
                print("[ERR] Invalid option.")
                
# =========================================================================
# --- 7B. FREE SIGN & FREE VERIFY (OFFLINE XML ATTESTATION) ---
# =========================================================================
def workflow_free_sign(sess: WalletSession) -> None:
    curves = ["secp256k1", "secp256r1", "ed25519"]
    net_code = "testnet" if sess.is_testnet else "mainnet"

    while True:
        print_session_header(sess, "Main / Free Sign")
        for i, c in enumerate(curves, 1):
            print(f"{path_banner(str(i) + ')')} {c}")
        print("----------------------------")
        print(f"{path_banner('0)')} Back to Main")

        choice = input("Select Curve: ").strip().lower()
        if choice in ("0", "b", "back"):
            return
        if choice in ("1", "secp256k1"):
            curve = "secp256k1"
        elif choice in ("2", "secp256r1"):
            curve = "secp256r1"
        elif choice in ("3", "ed25519"):
            curve = "ed25519"
        else:
            print("[ERR] Invalid selection.")
            continue

        path = f"{curve}|general|base58|{net_code}|{sess.account_index}"
        pub_hex = wire_get_pubkey(sess.signer, path)

        print_session_header(sess, f"Main / Free Sign / {curve}")
        print_wallet_address(f"Public Key ({path})", pub_hex)

        raw_text = input("\nEnter Input Text to Sign (or Enter to cancel): ").strip()
        if not raw_text:
            continue

        default_stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        stamp_in = input(f"Timestamp UTC (default '{default_stamp}'): ").strip()
        stamp_utc = stamp_in if stamp_in else default_stamp

        sha_only_in = input("Send SHA-256 digest only instead of full readable text? (y/N): ").strip().lower()
        sha_only = sha_only_in in ("y", "yes")
        if sha_only:
            print(f"\n{ANSI_YELLOW_BG} WARNING {ANSI_RESET} In SHA-256 mode, TallySafe OLED displays only a 64-hex hash instead of readable text.")
            print("          Recommended: Keep disabled for short readable messages; use SHA-256 only for large/multiline files.")
            proceed = input("Continue with blind SHA-256 mode? (y/N): ").strip().lower()
            if proceed not in ("y", "yes"):
                continue

        req = tbuild.TxRequestGeneral(
            curve=curve,
            is_testnet=sess.is_testnet,
            account_index=sess.account_index,
            raw_text=raw_text,
            timestamp_utc=stamp_utc,
            send_sha256_only=sha_only,
        )

        print(f"\n[SHA256] {req.compute_sha256_hex()}")
        print(f"[MODE  ] {'SHA-256 Digest Only (64 hex)' if sha_only else 'Full Stamped Text (Human-Readable OLED)'}")

        sig_b64 = wire_sign_frame(sess.signer, req.to_wire_frame())
        res = tbuild.TxBuilderGeneral.verify_and_assemble(req, pub_hex, sig_b64)

        print("\n============== FREE SIGN VERIFIED OK ==============")
        print(f"  Path       : {res.curve_path}")
        print(f"  Public Key : {res.pubkey_hex}")
        print(f"  Timestamp  : {res.timestamp_utc}")
        print(f"  SHA-256    : {res.sha256_hex}")
        print(f"  Signed Mode: {'SHA-256 Digest Only' if res.signed_sha256_only else 'Full Stamped Text'}")
        print(f"  Sig (B64)  : {res.signature_b64}")
        print("===================================================")

        default_xml = f"tallysafe_sign_{res.curve}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.xml"
        xml_in = input(f"\nExport Signed XML filename (default '{default_xml}', or 0 to bypass): ").strip()
        if xml_in != "0":
            xml_path = xml_in if xml_in else default_xml
            tbuild.TxBuilderGeneral.save_attestation_xml(xml_path, res)
            print(f"[OK] Saved attestation XML -> {xml_path}")
            input("\nPress Enter to continue...")


def workflow_free_verify(sess: WalletSession) -> None:
    print_session_header(sess, "Main / Free Verify")
    xml_path = input("\nPaste signed XML file path/name (or Enter to cancel): ").strip().strip('"')
    if not xml_path:
        return

    loaded = tbuild.TxBuilderGeneral.load_attestation_xml(xml_path)
    host_valid, sha_hex, wire_payload = tbuild.TxBuilderGeneral.verify_detached(
        loaded.curve,
        loaded.pubkey_hex,
        loaded.signature_b64,
        loaded.message_text,
        loaded.timestamp_utc,
        loaded.signed_sha256_only,
    )

    print("\n============== FREE VERIFY RESULT ===============")
    print(f"  XML File   : {xml_path}")
    print(f"  Curve      : {loaded.curve} ({'Testnet' if loaded.is_testnet else 'Mainnet'})")
    print(f"  Public Key : {loaded.pubkey_hex}")
    print(f"  Timestamp  : {loaded.timestamp_utc or '(none)'}")
    print(f"  Message    : {loaded.message_text}")
    print(f"  SHA-256    : {sha_hex}")
    print(f"  Mode       : {'SHA-256 Digest Only' if loaded.signed_sha256_only else 'Full Stamped Text'}")
    print(f"  Host Check : {'VALID OK' if host_valid else 'INVALID SIGNATURE'}")

    if any(ch in wire_payload for ch in ("#", "\r", "\n")):
        print("  Device OLED: Skipped (payload contains '#' or newline).")
    else:
        verdict = wire_verify_frame(
            sess.signer,
            f"verify~{loaded.curve}~{loaded.pubkey_hex}|{loaded.signature_b64}|{wire_payload}#",
        )
        print(f"  Device OLED: verify~{loaded.curve}~{verdict}")
    print("=================================================")
    input("\nPress Enter to continue...")


# =========================================================================
# --- 8. MAIN SESSION LOOP ---
# =========================================================================
def main() -> None:
    try:
        sess = init_vault_session()
    except Exception as exc:
        print(f"\n[ERR] Vault initialization failed: {exc}")
        return

    if not sess:
        print("\nGood Bye.. Press any key to exit.")
        if os.name == "nt":
            msvcrt.getwch()
        return

    try:
        while True:
            print_session_header(sess, "Main")
            print(f"{path_banner('1)')} Family 1: UTXO (BTC / LTC)")
            print(f"{path_banner('2)')} Family 2: EVM  (ETH / BNB / ETC)")
            print(f"{path_banner('3)')} Family 3: SOL  (SOL / USDC / EURC / USDT)")
            print(f"{path_banner('4)')} Family 4: ZKL  (AZM — nnmod251)")
            print(f"{path_banner('5)')} Family 5: GPP  (GPP / 2ZR / IRR)")
            print(f"{path_banner('6)')} Free Sign      (General Message & XML Export)")
            print(f"{path_banner('7)')} Free Verify    (Import Signed XML & OLED Check)")
            print("------------------------------------------------------------")
            print(f"{path_banner('A)')} Change Wallet Account #")
            print(f"{path_banner('N)')} Toggle Mainnet / Testnet")
            print("----------------------------")
            print(f"{path_banner('Q)')} Quit & Zeroize Session")

            choice = input("\nSelect option (1..7, A, N, or Q): ").strip().lower()
            try:
                if choice == "1":
                    workflow_family_utxo(sess)
                elif choice == "2":
                    workflow_family_evm(sess)
                elif choice == "3":
                    workflow_family_sol(sess)
                elif choice == "4":
                    workflow_family_zkl(sess)
                elif choice == "5":
                    workflow_family_gpp(sess)
                elif choice == "6":
                    workflow_free_sign(sess)
                elif choice == "7":
                    workflow_free_verify(sess)
                elif choice == "a":
                    new_a = input(f"Enter new Account # (current {sess.account_index}): ").strip()
                    if new_a.isdigit():
                        sess.account_index = int(new_a)
                        print(f"[OK] Switched active wallet index to Account #{sess.account_index}.")
                elif choice == "n":
                    sess.is_testnet = not sess.is_testnet
                    print(f"[OK] Switched environment to {env_banner(sess.is_testnet)}")
                    if sess.is_testnet:
                        print(f"     {env_banner(True)} Warning: Testnet active. Verify addresses & faucet funds before signing.")
                elif choice in ("q", "quit", "exit"):
                    break
                else:
                    print("[ERR] Invalid option.")
            except KeyboardInterrupt:
                print("\n[INFO] Cancelled — returned to Main Menu.")
            except Exception as exc:
                print(f"\n[ERR] {exc}")
    finally:
        sess.signer.close()
        print("\n[OK] Signer closed & session RAM zeroized.")
        print("Good Bye.. Press any key to exit.")
        if os.name == "nt":
            msvcrt.getwch()

if __name__ == "__main__":
    main()
