#!/usr/bin/env python3
"""
TallyBox Multi-Chain Transaction Builders & Verifiers
Module: tallybox_builders.py (Version 3.0)
Updated: 2026-12-23

Direct Python port of all 5 C# testbench transaction builders in unified order:
- Family 1: UTXO (BTC / LTC — BIP-143 P2WPKH, 1..3 inputs, auto-change >= 546 sat)
- Family 2: EVM  (ETH / BNB EIP-1559 Type-2; ETC Legacy EIP-155)
- Family 3: SOL  (SOL 150B transfer; USDC/EURC/USDT 214B TransferChecked & 320B +ATA)
- Family 4: ZKL  (AZM nnmod251|zklock168 session lock rotation A_n -> A_{n+1})
- Family 5: GPP  (GPP / 2ZR / IRR secp256r1 22-field tilde-delimited broadcast parcel)

Copyright (c) 2026 shahiN Noursalehi. All rights reserved.
Licensed for academic, research, and audit purposes only (see LICENSE).
Commercial use, execution, modification, or redistribution outside this repository is prohibited.

MixofTix Was Here!
"""

import os
import time
import base64
import struct
import hashlib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

import core.tallybox_crypto as tcrypto

# =========================================================================
# --- FAMILY 1: UTXO (BTC / LTC — NATIVE SEGWIT P2WPKH) ---
# =========================================================================
@dataclass
class TxInputUtxo:
    txid_hex: str = ""
    vout: int = 0
    amount_sat: int = 0

@dataclass
class TxRequestUtxo:
    coin_tag: str = "btc"
    is_testnet: bool = False
    account_index: int = 0
    inputs: list[TxInputUtxo] = field(default_factory=list)
    to_address: str = ""
    out_sat: int = 0
    fee_sat: int = 0

    @property
    def expected_hrp(self) -> str:
        key = (self.coin_tag.strip().lower(), self.is_testnet)
        mapping = {
            ("btc", False): "bc",
            ("btc", True): "tb",
            ("ltc", False): "ltc",
            ("ltc", True): "tltc",
        }
        if key not in mapping:
            raise ValueError("Supported UTXO coins are btc and ltc.")
        return mapping[key]

    def get_curve_path(self) -> str:
        coin = self.coin_tag.strip().lower()
        net = "testnet" if self.is_testnet else "mainnet"
        return f"secp256k1|{coin}|segwit|{net}|{self.account_index}"

    def to_wire_frame(self) -> str:
        if not (1 <= len(self.inputs) <= 3):
            raise ValueError("UTXO transactions must contain 1 to 3 inputs.")
        expected_prefix = self.expected_hrp + "1"
        if not self.to_address.strip().lower().startswith(expected_prefix):
            raise ValueError(
                f"Recipient address must start with '{expected_prefix}' for "
                f"{self.coin_tag.upper()} {'Testnet' if self.is_testnet else 'Mainnet'}."
            )
        total_in = 0
        for inp in self.inputs:
            if len(inp.txid_hex.strip()) != 64:
                raise ValueError("Each UTXO TxId must be 64 hex characters.")
            total_in += inp.amount_sat
        if total_in < self.out_sat + self.fee_sat:
            raise ValueError(f"Insufficient UTXO funds: totalIn={total_in} < out+fee={self.out_sat + self.fee_sat}.")

        inputs_str = ",".join(
            f"{i.txid_hex.strip().lower()}:{i.vout}:{i.amount_sat}" for i in self.inputs
        )
        return f"sign~{self.get_curve_path()}~{inputs_str}|{self.to_address.strip()}:{self.out_sat}|{self.fee_sat}#"

@dataclass
class SignedResultUtxo:
    self_address: str = ""
    change_sat: int = 0
    txid_hex: str = ""
    raw_signed_tx_hex: str = ""

class TxBuilderUtxo:
    DUST_LIMIT_SAT = 546
    SEQUENCE_RBF = 0xFFFFFFFD
    SIGHASH_ALL = 0x01

    @staticmethod
    def _build_p2wpkh_script(pkh20: bytes) -> bytes:
        return b"\x00\x14" + pkh20

    @staticmethod
    def _write_var_bytes(data: bytes) -> bytes:
        if len(data) >= 0xFD:
            raise ValueError("Script length exceeds single-byte varint.")
        return bytes([len(data)]) + data

    @classmethod
    def compute_input_sighash(cls, req: TxRequestUtxo, input_index: int, self_pkh20: bytes) -> bytes:
        total_in = sum(inp.amount_sat for inp in req.inputs)
        change_sat = total_in - req.out_sat - req.fee_sat

        prevouts = b"".join(
            bytes.fromhex(inp.txid_hex)[::-1] + struct.pack("<I", inp.vout)
            for inp in req.inputs
        )
        hash_prevouts = tcrypto.double_sha256(prevouts)

        sequences = struct.pack("<I", cls.SEQUENCE_RBF) * len(req.inputs)
        hash_sequence = tcrypto.double_sha256(sequences)

        to_pkh20 = tcrypto.decode_segwit_prog20(req.to_address.strip())
        outputs = struct.pack("<Q", req.out_sat) + cls._write_var_bytes(cls._build_p2wpkh_script(to_pkh20))
        if change_sat >= cls.DUST_LIMIT_SAT:
            outputs += struct.pack("<Q", change_sat) + cls._write_var_bytes(cls._build_p2wpkh_script(self_pkh20))
        hash_outputs = tcrypto.double_sha256(outputs)

        script_code = b"\x19\x76\xa9\x14" + self_pkh20 + b"\x88\xac"
        target_in = req.inputs[input_index]

        preimage = (
            struct.pack("<I", 2)
            + hash_prevouts
            + hash_sequence
            + bytes.fromhex(target_in.txid_hex)[::-1]
            + struct.pack("<I", target_in.vout)
            + script_code
            + struct.pack("<Q", target_in.amount_sat)
            + struct.pack("<I", cls.SEQUENCE_RBF)
            + hash_outputs
            + struct.pack("<II", 0, cls.SIGHASH_ALL)
        )
        return tcrypto.double_sha256(preimage)

    @classmethod
    def _parse_der_with_sighash_to_raw64(cls, der_with_hash: bytes) -> bytes:
        if len(der_with_hash) < 9 or der_with_hash[0] != 0x30:
            raise ValueError("Invalid DER sequence header.")
        if der_with_hash[-1] != cls.SIGHASH_ALL:
            raise ValueError(f"Unexpected sighash byte 0x{der_with_hash[-1]:02X} (expected 0x01).")
        if der_with_hash[1] + 3 != len(der_with_hash):
            raise ValueError("Invalid DER sequence length.")

        idx = 2
        if der_with_hash[idx] != 0x02:
            raise ValueError("Missing DER integer tag for R.")
        r_len = der_with_hash[idx + 1]
        r_bytes = der_with_hash[idx + 2:idx + 2 + r_len]
        idx += 2 + r_len

        if der_with_hash[idx] != 0x02:
            raise ValueError("Missing DER integer tag for S.")
        s_len = der_with_hash[idx + 1]
        s_bytes = der_with_hash[idx + 2:idx + 2 + s_len]

        if r_bytes and r_bytes[0] == 0x00:
            r_bytes = r_bytes[1:]
        if s_bytes and s_bytes[0] == 0x00:
            s_bytes = s_bytes[1:]
        if len(r_bytes) > 32 or len(s_bytes) > 32:
            raise ValueError("DER integer exceeds 32 bytes.")

        return r_bytes.rjust(32, b"\x00") + s_bytes.rjust(32, b"\x00")

    @classmethod
    def verify_and_assemble_signed_tx(cls, req: TxRequestUtxo, comp_pub_hex: str, sigs_b64_csv: str) -> SignedResultUtxo:
        comp_pub33 = tcrypto.hex_to_bytes(comp_pub_hex)
        if len(comp_pub33) != 33:
            raise ValueError("Compressed public key must be 33 bytes (66 hex chars).")

        self_pkh20 = tcrypto.hash160(comp_pub33)
        to_pkh20 = tcrypto.decode_segwit_prog20(req.to_address.strip())

        b64_parts = [p.strip() for p in sigs_b64_csv.strip().split(",") if p.strip()]
        if len(b64_parts) != len(req.inputs):
            raise ValueError(f"Expected {len(req.inputs)} signatures, received {len(b64_parts)}.")

        verified_der_sigs: list[bytes] = []
        for i, b64_str in enumerate(b64_parts):
            der_with_hash = base64.b64decode(b64_str)
            raw64 = cls._parse_der_with_sighash_to_raw64(der_with_hash)
            sighash = cls.compute_input_sighash(req, i, self_pkh20)
            if not tcrypto.k1_verify_raw(comp_pub33, sighash, raw64):
                raise ValueError(f"ECDSA verification failed on UTXO input #{i}.")
            verified_der_sigs.append(der_with_hash)

        total_in = sum(inp.amount_sat for inp in req.inputs)
        change_sat = total_in - req.out_sat - req.fee_sat
        has_change = change_sat >= cls.DUST_LIMIT_SAT

        in_body = bytearray([len(req.inputs)])
        for inp in req.inputs:
            in_body += bytes.fromhex(inp.txid_hex)[::-1]
            in_body += struct.pack("<I", inp.vout)
            in_body.append(0x00)
            in_body += struct.pack("<I", cls.SEQUENCE_RBF)

        out_body = bytearray([2 if has_change else 1])
        out_body += struct.pack("<Q", req.out_sat)
        out_body += cls._write_var_bytes(cls._build_p2wpkh_script(to_pkh20))
        if has_change:
            out_body += struct.pack("<Q", change_sat)
            out_body += cls._write_var_bytes(cls._build_p2wpkh_script(self_pkh20))

        wit_body = bytearray()
        for der_sig in verified_der_sigs:
            wit_body.append(0x02)
            wit_body += cls._write_var_bytes(der_sig)
            wit_body += cls._write_var_bytes(comp_pub33)

        raw_tx = struct.pack("<I", 2) + b"\x00\x01" + bytes(in_body) + bytes(out_body) + bytes(wit_body) + struct.pack("<I", 0)
        legacy_tx_for_id = struct.pack("<I", 2) + bytes(in_body) + bytes(out_body) + struct.pack("<I", 0)
        txid_hex = tcrypto.double_sha256(legacy_tx_for_id)[::-1].hex()

        return SignedResultUtxo(
            self_address=tcrypto.encode_segwit_address(req.expected_hrp, self_pkh20),
            change_sat=change_sat if has_change else 0,
            txid_hex=txid_hex,
            raw_signed_tx_hex=raw_tx.hex(),
        )
# =========================================================================
# --- FAMILY 2: EVM (ETH / BNB EIP-1559 & ETC LEGACY EIP-155) ---
# =========================================================================
@dataclass
class TxRequestEvm:
    coin_tag: str = "eth"
    is_testnet: bool = False
    account_index: int = 0
    chain_id: int = 1
    nonce: int = 0
    to_address: str = ""
    value_wei: int = 0
    max_fee_per_gas_wei: int = 0
    max_priority_fee_per_gas_wei: int = 0
    gas_limit: int = 21000

    @staticmethod
    def to_minimal_hex(val: int) -> str:
        if val < 0:
            raise ValueError("RLP integers cannot be negative.")
        return "0" if val == 0 else format(val, "x")

    def get_curve_path(self) -> str:
        coin = self.coin_tag.strip().lower()
        net = "testnet" if self.is_testnet else "mainnet"
        return f"secp256k1|{coin}|base58|{net}|{self.account_index}"

    def to_wire_frame(self) -> str:
        to_clean = self.to_address.strip()
        if to_clean.lower().startswith("0x"):
            to_clean = to_clean[2:]
        if len(to_clean) != 40:
            raise ValueError("EVM recipient address must be 40 hex characters.")

        return (
            f"sign~{self.get_curve_path()}~"
            f"{self.to_minimal_hex(self.chain_id)}|"
            f"{self.to_minimal_hex(self.nonce)}|"
            f"{to_clean.lower()}|"
            f"{self.to_minimal_hex(self.value_wei)}|"
            f"{self.to_minimal_hex(self.max_fee_per_gas_wei)}|"
            f"{self.to_minimal_hex(self.max_priority_fee_per_gas_wei)}|"
            f"{self.to_minimal_hex(self.gas_limit)}#"
        )

@dataclass
class SignedResultEvm:
    sender_address: str = ""
    sighash_hex: str = ""
    tx_hash_hex: str = ""
    y_parity: int = 0
    raw_signed_tx_hex: str = ""

class TxBuilderEvm:
    @staticmethod
    def is_legacy_eip155(req: TxRequestEvm) -> bool:
        return req.coin_tag.strip().lower() == "etc" or req.chain_id in (61, 63)

    @classmethod
    def build_unsigned_payload(cls, req: TxRequestEvm) -> bytes:
        to_bytes = tcrypto.hex_to_bytes(req.to_address)
        if len(to_bytes) != 20:
            raise ValueError("Recipient address must be 20 bytes.")

        if cls.is_legacy_eip155(req):
            return tcrypto.rlp_encode_list([
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.nonce)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.max_fee_per_gas_wei)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.gas_limit)),
                tcrypto.rlp_encode_bytes(to_bytes),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.value_wei)),
                tcrypto.rlp_encode_bytes(b""),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.chain_id)),
                tcrypto.rlp_encode_bytes(b""),
                tcrypto.rlp_encode_bytes(b""),
            ])

        rlp_body = tcrypto.rlp_encode_list([
            tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.chain_id)),
            tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.nonce)),
            tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.max_priority_fee_per_gas_wei)),
            tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.max_fee_per_gas_wei)),
            tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.gas_limit)),
            tcrypto.rlp_encode_bytes(to_bytes),
            tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.value_wei)),
            tcrypto.rlp_encode_bytes(b""),
            tcrypto.rlp_encode_list([]),
        ])
        return b"\x02" + rlp_body

    @classmethod
    def verify_and_assemble_signed_tx(cls, req: TxRequestEvm, comp_pub_hex: str, sig_b64: str) -> SignedResultEvm:
        comp_pub33 = tcrypto.hex_to_bytes(comp_pub_hex)
        if len(comp_pub33) != 33:
            raise ValueError("Compressed public key must be 33 bytes (66 hex chars).")

        sig_bytes = base64.b64decode(sig_b64.strip())
        if len(sig_bytes) != 65:
            raise ValueError(f"Expected 65-byte EVM signature, got {len(sig_bytes)} bytes.")

        r32 = sig_bytes[0:32]
        s32 = sig_bytes[32:64]
        sighash = tcrypto.keccak256(cls.build_unsigned_payload(req))

        if not tcrypto.k1_verify_raw(comp_pub33, sighash, sig_bytes[0:64]):
            raise ValueError("ECDSA signature verification failed against device public key.")

        expected_q = tcrypto.k1_decompress_pubkey(comp_pub33)
        resolved_v = -1
        for v in (0, 1):
            rec_q = tcrypto.k1_ecrecover(sighash, r32, s32, v)
            if rec_q == expected_q:
                resolved_v = v
                break
        if resolved_v < 0:
            raise ValueError("Could not resolve matching yParity (v) for sender public key.")

        to_bytes = tcrypto.hex_to_bytes(req.to_address)
        r_int = int.from_bytes(r32, "big")
        s_int = int.from_bytes(s32, "big")

        if cls.is_legacy_eip155(req):
            eip155_v = req.chain_id * 2 + 35 + resolved_v
            raw_tx = tcrypto.rlp_encode_list([
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.nonce)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.max_fee_per_gas_wei)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.gas_limit)),
                tcrypto.rlp_encode_bytes(to_bytes),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.value_wei)),
                tcrypto.rlp_encode_bytes(b""),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(eip155_v)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(r_int)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(s_int)),
            ])
        else:
            signed_rlp = tcrypto.rlp_encode_list([
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.chain_id)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.nonce)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.max_priority_fee_per_gas_wei)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.max_fee_per_gas_wei)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.gas_limit)),
                tcrypto.rlp_encode_bytes(to_bytes),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(req.value_wei)),
                tcrypto.rlp_encode_bytes(b""),
                tcrypto.rlp_encode_list([]),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(resolved_v)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(r_int)),
                tcrypto.rlp_encode_bytes(tcrypto.bigint_to_minimal_be(s_int)),
            ])
            raw_tx = b"\x02" + signed_rlp

        return SignedResultEvm(
            sender_address=tcrypto.k1_derive_ethereum_address(comp_pub33),
            sighash_hex="0x" + sighash.hex(),
            tx_hash_hex="0x" + tcrypto.keccak256(raw_tx).hex(),
            y_parity=resolved_v,
            raw_signed_tx_hex="0x" + raw_tx.hex(),
        )
# =========================================================================
# --- FAMILY 3: SOLANA (SOL & SPL USDC / EURC / USDT) ---
# =========================================================================
@dataclass
class SolSplTokenDef:
    tag: str
    label: str
    decimals: int
    mainnet_mint_b58: str
    devnet_mint_b58: str

@dataclass
class TxRequestSol:
    coin_tag: str = "sol"
    is_testnet: bool = False
    account_index: int = 0
    to_address_b58: str = ""
    raw_amount: int = 0
    fee_lamports: int = 5000
    recent_blockhash_b58: str = ""

    def get_curve_path(self) -> str:
        tag = self.coin_tag.strip().lower()
        net = "testnet" if self.is_testnet else "mainnet"
        return f"ed25519|sol|base58|{net}|{self.account_index}" if tag == "sol" else f"ed25519|sol|base58|{net}|{self.account_index}|{tag}"

    def to_wire_frame(self) -> str:
        tag = self.coin_tag.strip().lower()
        if tag != "sol" and tag not in TxBuilderSol.SPL_TOKENS:
            raise ValueError(f"Unsupported Solana coin tag: '{self.coin_tag}'.")
        to_pub32 = tcrypto.base58_decode_32(self.to_address_b58.strip())
        bh32 = tcrypto.base58_decode_32(self.recent_blockhash_b58.strip())
        if self.raw_amount <= 0:
            raise ValueError("Transfer amount must be greater than 0.")
        if not (1 <= self.fee_lamports <= 1_000_000_000):
            raise ValueError("SOL fee must be between 1 and 1,000,000,000 lamports.")

        net_flag = "t" if self.is_testnet else "m"
        return f"sign~{self.get_curve_path()}~{net_flag}|{to_pub32.hex()}|{self.raw_amount}|{self.fee_lamports}|{bh32.hex()}#"

@dataclass
class SignedResultSol:
    coin_label: str = "SOL"
    sender_address_b58: str = ""
    source_ata_b58: str = ""
    dest_ata_b58: str = ""
    signature_b58: str = ""
    raw_signed_tx_b64: str = ""
    message_hex: str = ""

class TxBuilderSol:
    SPL_TOKEN_PROGRAM_B58 = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
    ATA_PROGRAM_B58 = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
    ATA_RENT_LAMPORTS = 2_039_280

    SPL_TOKENS: dict[str, SolSplTokenDef] = {
        "usdc": SolSplTokenDef(
            tag="usdc", label="USDC", decimals=6,
            mainnet_mint_b58="EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            devnet_mint_b58="4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
        ),
        "eurc": SolSplTokenDef(
            tag="eurc", label="EURC", decimals=6,
            mainnet_mint_b58="HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr",
            devnet_mint_b58="HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr",
        ),
        "usdt": SolSplTokenDef(
            tag="usdt", label="USDT", decimals=6,
            mainnet_mint_b58="Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
            devnet_mint_b58="BR4yGT4yzLNdEhHVFN6sSPZC5hVotsSC7BaWEJd6oiuP",
        ),
    }

    @classmethod
    def try_get_spl_token(cls, coin_tag: str) -> SolSplTokenDef | None:
        return cls.SPL_TOKENS.get(coin_tag.strip().lower())

    @classmethod
    def derive_ata_pda(cls, owner32: bytes, mint32: bytes) -> bytes:
        tok_prog = tcrypto.base58_decode_32(cls.SPL_TOKEN_PROGRAM_B58)
        ata_prog = tcrypto.base58_decode_32(cls.ATA_PROGRAM_B58)
        marker = b"ProgramDerivedAddress"
        for bump in range(255, -1, -1):
            candidate = hashlib.sha256(owner32 + tok_prog + mint32 + bytes([bump]) + ata_prog + marker).digest()
            if not tcrypto.ed25519_is_on_curve(candidate):
                return candidate
        raise RuntimeError("Failed to derive off-curve Associated Token Account PDA.")

    @classmethod
    def derive_ata_address_b58(cls, owner_wallet_b58: str, mint_b58: str) -> str:
        owner32 = tcrypto.base58_decode_32(owner_wallet_b58.strip())
        mint32 = tcrypto.base58_decode_32(mint_b58.strip())
        return tcrypto.base58_encode(cls.derive_ata_pda(owner32, mint32))

    @staticmethod
    def build_transfer_message_150(from_pub32: bytes, to_pub32: bytes, raw_amount: int, bh32: bytes) -> bytes:
        msg = bytearray(150)
        msg[0:4] = b"\x01\x00\x01\x03"
        msg[4:36] = from_pub32
        msg[36:68] = to_pub32
        msg[100:132] = bh32
        msg[132:138] = b"\x01\x02\x02\x00\x01\x0C"
        msg[138:142] = struct.pack("<I", 2)
        msg[142:150] = struct.pack("<Q", raw_amount)
        return bytes(msg)

    @classmethod
    def build_transfer_checked_214(
        cls, from_pub32: bytes, to_pub32: bytes, raw_amount: int, bh32: bytes, token: SolSplTokenDef, is_testnet: bool
    ) -> tuple[bytes, str, str]:
        mint_b58 = token.devnet_mint_b58 if is_testnet else token.mainnet_mint_b58
        mint32 = tcrypto.base58_decode_32(mint_b58)
        tok_prog32 = tcrypto.base58_decode_32(cls.SPL_TOKEN_PROGRAM_B58)

        src_ata32 = cls.derive_ata_pda(from_pub32, mint32)
        dst_ata32 = cls.derive_ata_pda(to_pub32, mint32)

        msg = bytearray(214)
        msg[0:4] = b"\x01\x00\x02\x05"
        msg[4:36] = from_pub32
        msg[36:68] = src_ata32
        msg[68:100] = dst_ata32
        msg[100:132] = mint32
        msg[132:164] = tok_prog32
        msg[164:196] = bh32
        msg[196:205] = b"\x01\x04\x04\x01\x03\x02\x00\x0A\x0C"
        msg[205:213] = struct.pack("<Q", raw_amount)
        msg[213] = token.decimals
        return bytes(msg), tcrypto.base58_encode(src_ata32), tcrypto.base58_encode(dst_ata32)

    @classmethod
    def build_create_ata_and_transfer_320(
        cls, from_pub32: bytes, to_pub32: bytes, raw_amount: int, bh32: bytes, token: SolSplTokenDef, is_testnet: bool
    ) -> tuple[bytes, str, str]:
        mint_b58 = token.devnet_mint_b58 if is_testnet else token.mainnet_mint_b58
        mint32 = tcrypto.base58_decode_32(mint_b58)
        tok_prog32 = tcrypto.base58_decode_32(cls.SPL_TOKEN_PROGRAM_B58)
        ata_prog32 = tcrypto.base58_decode_32(cls.ATA_PROGRAM_B58)

        src_ata32 = cls.derive_ata_pda(from_pub32, mint32)
        dst_ata32 = cls.derive_ata_pda(to_pub32, mint32)

        msg = bytearray(320)
        msg[0:4] = b"\x01\x00\x05\x08"
        msg[4:36] = from_pub32
        msg[36:68] = src_ata32
        msg[68:100] = dst_ata32
        msg[100:132] = to_pub32
        msg[132:164] = mint32
        msg[196:228] = tok_prog32
        msg[228:260] = ata_prog32
        msg[260:292] = bh32

        msg[292] = 0x02
        msg[293:303] = b"\x07\x06\x00\x02\x03\x04\x05\x06\x01\x01"
        msg[303:311] = b"\x06\x04\x01\x04\x02\x00\x0A\x0C"
        msg[311:319] = struct.pack("<Q", raw_amount)
        msg[319] = token.decimals
        return bytes(msg), tcrypto.base58_encode(src_ata32), tcrypto.base58_encode(dst_ata32)

    @classmethod
    def verify_and_assemble_signed_tx(cls, req: TxRequestSol, ed25519_pub_hex: str, sig_b64: str) -> SignedResultSol:
        pub32 = tcrypto.hex_to_bytes(ed25519_pub_hex)
        if len(pub32) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes (64 hex chars).")

        sig64 = base64.b64decode(sig_b64.strip())
        if len(sig64) != 64:
            raise ValueError(f"Expected 64-byte Ed25519 signature, got {len(sig64)} bytes.")

        tag = req.coin_tag.strip().lower()
        to_pub32 = tcrypto.base58_decode_32(req.to_address_b58.strip())
        bh32 = tcrypto.base58_decode_32(req.recent_blockhash_b58.strip())
        src_ata_b58 = ""
        dst_ata_b58 = ""

        if tag == "sol":
            coin_label = "SOL"
            msg = cls.build_transfer_message_150(pub32, to_pub32, req.raw_amount, bh32)
        else:
            spl_tok = cls.try_get_spl_token(tag)
            if not spl_tok:
                raise ValueError(f"Unsupported Solana coin tag: '{req.coin_tag}'.")
            is_ata_init = req.fee_lamports >= cls.ATA_RENT_LAMPORTS
            coin_label = f"{spl_tok.label} (+ATA)" if is_ata_init else spl_tok.label
            if is_ata_init:
                msg, src_ata_b58, dst_ata_b58 = cls.build_create_ata_and_transfer_320(
                    pub32, to_pub32, req.raw_amount, bh32, spl_tok, req.is_testnet
                )
            else:
                msg, src_ata_b58, dst_ata_b58 = cls.build_transfer_checked_214(
                    pub32, to_pub32, req.raw_amount, bh32, spl_tok, req.is_testnet
                )

        if not tcrypto.ed25519_verify(pub32, msg, sig64):
            raise ValueError("Ed25519 signature verification failed against device public key.")

        wire_tx = b"\x01" + sig64 + msg
        return SignedResultSol(
            coin_label=coin_label,
            sender_address_b58=tcrypto.base58_encode(pub32),
            source_ata_b58=src_ata_b58,
            dest_ata_b58=dst_ata_b58,
            signature_b58=tcrypto.base58_encode(sig64),
            raw_signed_tx_b64=base64.b64encode(wire_tx).decode("ascii"),
            message_hex=msg.hex(),
        )
# =========================================================================
# --- FAMILY 4: ZKL (AZM — NNMOD251 | ZKLOCK168) ---
# =========================================================================
@dataclass
class TxRequestZkl:
    coin_tag: str = "azm"
    is_testnet: bool = False
    account_index: int = 0
    session_index: int = 0
    to_address: str = ""
    amount: float = 0.0

    @property
    def coin_symbol_upper(self) -> str:
        return (self.coin_tag or "azm").strip().upper()

    @property
    def compact_amount(self) -> str:
        s = f"{self.amount:.8f}".rstrip("0").rstrip(".")
        return s if s else "0"

    def get_curve_path(self) -> str:
        coin = (self.coin_tag or "azm").strip().lower()
        net = "testnet" if self.is_testnet else "mainnet"
        return f"nnmod251|{coin}|zklock168|{net}|{self.account_index}"

    def to_publock_wire_frame(self, override_session: int | None = None) -> str:
        sess = self.session_index if override_session is None else override_session
        return f"publock~{self.get_curve_path()}~{sess}#"

    def to_sign_wire_frame(self) -> str:
        if not self.to_address.strip():
            raise ValueError("Recipient lock or address is required.")
        if self.amount <= 0:
            raise ValueError("Transfer amount must be greater than zero.")
        return f"sign~{self.get_curve_path()}~{self.to_address.strip()}|{self.compact_amount}|{self.session_index}#"

@dataclass
class SignedResultZkl:
    curve_path: str = ""
    account_index: int = 0
    burned_session_index: int = 0
    spent_lock_hex: str = ""
    next_change_lock_hex: str = ""
    tx_digest_hex: str = ""
    signature_b64: str = ""
    signature_hex: str = ""

class TxBuilderZkl:
    @staticmethod
    def compute_tx_digest(req: TxRequestZkl) -> bytes:
        preimage = f"{req.coin_symbol_upper}|{req.to_address.strip()}|{req.compact_amount}".encode("utf-8")
        return tcrypto.sha256(preimage)

    @staticmethod
    def parse_publock_payload(payload: str) -> tuple[int, str]:
        parts = payload.strip().split("|", 1)
        if len(parts) == 2 and parts[0].isdigit():
            return int(parts[0]), parts[1].strip()
        return 0, payload.strip()

    @classmethod
    def assemble_signed_spend(
        cls, req: TxRequestZkl, spent_lock_hex: str, next_change_lock_hex: str, sig_b64: str
    ) -> SignedResultZkl:
        clean_b64 = sig_b64.strip()
        sig_bytes = base64.b64decode(clean_b64)
        if len(sig_bytes) != 32:
            raise ValueError(f"Expected 32-byte NN251 signature, got {len(sig_bytes)} bytes.")

        tx_digest = cls.compute_tx_digest(req)
        return SignedResultZkl(
            curve_path=req.get_curve_path(),
            account_index=req.account_index,
            burned_session_index=req.session_index,
            spent_lock_hex=spent_lock_hex.strip(),
            next_change_lock_hex=next_change_lock_hex.strip(),
            tx_digest_hex=tx_digest.hex(),
            signature_b64=clean_b64,
            signature_hex=sig_bytes.hex(),
        )
# =========================================================================
# --- FAMILY 5: GPP (GPP / IRR / 2ZR — SECP256R1 DAG PARCEL) ---
# =========================================================================
@dataclass
class TxRequestGpp:
    coin_tag: str = "gpp"
    is_testnet: bool = False
    account_index: int = 0
    graph_from: str = "gpp_mars.mixoftix.net"
    graph_to: str = "gpp_mars.mixoftix.net"
    wallet_to: str = ""
    amount: float = 0.0
    order_id: str = ""
    utc_unix: int = field(default_factory=lambda: int(time.time()))

    @property
    def coin_symbol_upper(self) -> str:
        return (self.coin_tag or "gpp").strip().upper()

    @property
    def formatted_amount(self) -> str:
        return f"{self.amount:.8f}"

    @property
    def compact_amount(self) -> str:
        s = f"{self.amount:.8f}".rstrip("0").rstrip(".")
        return s if s else "0"

    def get_base_curve_path(self) -> str:
        net = "testnet" if self.is_testnet else "mainnet"
        return f"secp256r1|gpp|base58|{net}|{self.account_index}"

    def get_curve_path(self) -> str:
        coin = self.coin_tag.strip().lower()
        base = self.get_base_curve_path()
        return base if coin == "gpp" else f"{base}|{coin}"

    def to_wire_frame(self) -> str:
        if not TxBuilderGpp.validate_wallet_address(self.wallet_to, self.is_testnet):
            raise ValueError("Invalid TallyBox recipient address (must start with boxB...).")
        if not (self.amount > 0):
            raise ValueError("GPP transfer amount must be greater than zero.")

        g_from = self.graph_from.strip()
        g_to = self.graph_to.strip()
        g_to_wire = "" if g_from.lower() == g_to.lower() else g_to

        w_to = self.wallet_to.strip()
        recip_wire = w_to[15:]

        return f"sign~{self.get_curve_path()}~{g_from}|{g_to_wire}|{recip_wire}|{self.compact_amount}|{self.order_id}|{self.utc_unix}#"

@dataclass
class SignedResultGpp:
    sender_address: str = ""
    pubkey_b58_compressed: str = ""
    sighash_hex: str = ""
    signature_b64: str = ""
    broadcast_order_csv: str = ""

class TxBuilderGpp:
    @staticmethod
    def derive_tallybox_identity(pub_bytes33_or_65: bytes, is_testnet: bool = False) -> tuple[str, str]:
        comp33 = tcrypto.r1_compress_pubkey(pub_bytes33_or_65)
        prefix_parity = "1" if comp33[0] == 0x03 else "2"
        pub_b58 = f"{tcrypto.base58_encode(comp33[1:])}*{prefix_parity}"
        pub_sha = hashlib.sha256(pub_b58.encode("ascii")).digest()
        raw_wallet_b58 = tcrypto.base58_encode(pub_sha)
        md5_11 = hashlib.md5(raw_wallet_b58.encode("ascii")).hexdigest()[:11]
        return f"boxB{md5_11}{raw_wallet_b58}", pub_b58

    @staticmethod
    def validate_wallet_address(addr: str, is_testnet: bool = False) -> bool:
        expected = "boxB"
        if not addr or not addr.startswith(expected) or len(addr) < (len(expected) + 43):
            return False
        md5_part = addr[len(expected):len(expected) + 11]
        raw_b58 = addr[len(expected) + 11:]
        return hashlib.md5(raw_b58.encode("ascii")).hexdigest()[:11] == md5_part

    @staticmethod
    def format_recipient_wire_token(wallet_to: str) -> str:
        clean = wallet_to.strip()
        if clean.startswith("boxB"):
            return clean[15:]
        raise ValueError("Recipient wallet must start with 'boxB'.")

    @staticmethod
    def _parse_canonical_der_to_raw64(der: bytes) -> bytes:
        if len(der) < 8 or der[0] != 0x30 or der[1] + 2 != len(der):
            raise ValueError("Invalid DER sequence header/length.")
        idx = 2
        if der[idx] != 0x02:
            raise ValueError("Missing DER integer tag for R.")
        r_len = der[idx + 1]
        r_bytes = der[idx + 2:idx + 2 + r_len]
        idx += 2 + r_len
        if der[idx] != 0x02:
            raise ValueError("Missing DER integer tag for S.")
        s_len = der[idx + 1]
        s_bytes = der[idx + 2:idx + 2 + s_len]

        if r_bytes and r_bytes[0] == 0x00:
            r_bytes = r_bytes[1:]
        if s_bytes and s_bytes[0] == 0x00:
            s_bytes = s_bytes[1:]
        if len(r_bytes) > 32 or len(s_bytes) > 32:
            raise ValueError("DER integer exceeds 32 bytes.")
        return r_bytes.rjust(32, b"\x00") + s_bytes.rjust(32, b"\x00")

    @staticmethod
    def compute_sighash(req: TxRequestGpp, sender_address: str) -> bytes:
        tx_data = (
            f"{req.graph_from.strip()}~{req.graph_to.strip()}~"
            f"{sender_address}~{req.wallet_to.strip()}~"
            f"{req.coin_symbol_upper}~{req.formatted_amount}~"
            f"{req.order_id}~{req.utc_unix}"
        )
        return tcrypto.sha256(tx_data.encode("utf-8"))

    @classmethod
    def verify_and_assemble_signed_tx(cls, req: TxRequestGpp, r1_comp_pub_hex: str, sig_b64: str) -> SignedResultGpp:
        comp_pub33 = tcrypto.hex_to_bytes(r1_comp_pub_hex)
        if len(comp_pub33) != 33:
            raise ValueError("Compressed secp256r1 public key must be 33 bytes (66 hex chars).")

        ident = cls.derive_tallybox_identity(comp_pub33, req.is_testnet)
        sender_addr, pubkey_b58 = ident[0], ident[1]
        clean_b64 = sig_b64.strip()
        raw64 = cls._parse_canonical_der_to_raw64(base64.b64decode(clean_b64))
        sighash = cls.compute_sighash(req, sender_addr)

        if not tcrypto.r1_verify_raw(comp_pub33, sighash, raw64):
            raise ValueError("secp256r1 DER signature verification failed against device public key.")

        order_csv = "~".join([
            "tallybox", "parcel_of_transaction",
            "graph_from", req.graph_from.strip(),
            "graph_to", req.graph_to.strip(),
            "wallet_from", sender_addr,
            "wallet_to", req.wallet_to.strip(),
            "order_currency", req.coin_symbol_upper,
            "order_amount", req.formatted_amount,
            "order_id", req.order_id,
            "order_utc_unix", str(req.utc_unix),
            "the_sign", clean_b64,
            "publicKey_xy_compressed", pubkey_b58,
        ])

        return SignedResultGpp(
            sender_address=sender_addr,
            pubkey_b58_compressed=pubkey_b58,
            sighash_hex="0x" + sighash.hex(),
            signature_b64=clean_b64,
            broadcast_order_csv=order_csv,
        )
# =========================================================================
# --- FAMILY 6: GENERAL (FREE SIGN & FREE VERIFY — OFFLINE XML) ---
# =========================================================================
@dataclass
class TxRequestGeneral:
    curve: str = "secp256k1"   # "secp256k1", "secp256r1", "ed25519"
    is_testnet: bool = False
    account_index: int = 0
    raw_text: str = ""
    timestamp_utc: str = ""
    send_sha256_only: bool = False

    @property
    def normalized_curve(self) -> str:
        return (self.curve or "secp256k1").strip().lower()

    def get_curve_path(self) -> str:
        net = "testnet" if self.is_testnet else "mainnet"
        return f"{self.normalized_curve}|general|base58|{net}|{self.account_index}"

    def get_canonical_stamped_text(self) -> str:
        msg = self.raw_text or ""
        stamp = (self.timestamp_utc or "").strip()
        return f"{msg}|{stamp}" if stamp else msg

    def compute_sha256_hex(self) -> str:
        return hashlib.sha256(self.get_canonical_stamped_text().encode("utf-8")).hexdigest()

    def get_wire_payload_text(self) -> str:
        return self.compute_sha256_hex() if self.send_sha256_only else self.get_canonical_stamped_text()

    def to_wire_frame(self) -> str:
        if not self.raw_text:
            raise ValueError("Input text cannot be empty.")
        payload = self.get_wire_payload_text()
        if any(ch in payload for ch in ("#", "\r", "\n")):
            raise ValueError("Raw text cannot contain '#', '\\r', or '\\n' (use SHA-256 mode for multiline text).")
        return f"sign~{self.get_curve_path()}~{payload}#"

@dataclass
class SignedResultGeneral:
    curve: str = "secp256k1"
    is_testnet: bool = False
    curve_path: str = ""
    pubkey_hex: str = ""
    message_text: str = ""
    timestamp_utc: str = ""
    sha256_hex: str = ""
    signed_wire_payload: str = ""
    signed_sha256_only: bool = False
    signature_b64: str = ""
    signature_hex: str = ""

class TxBuilderGeneral:
    SUPPORTED_CURVES = ("secp256k1", "secp256r1", "ed25519")

    @classmethod
    def _verify_raw(cls, curve: str, pub_bytes: bytes, msg_sha256: bytes, sig_bytes: bytes) -> bool:
        if curve == "secp256k1":
            return tcrypto.k1_verify_raw(pub_bytes, msg_sha256, sig_bytes)
        if curve == "secp256r1":
            return tcrypto.r1_verify_raw(pub_bytes, msg_sha256, sig_bytes)
        if curve == "ed25519":
            return tcrypto.ed25519_verify(pub_bytes, msg_sha256, sig_bytes)
        raise ValueError(f"Unsupported curve '{curve}'.")

    @classmethod
    def verify_and_assemble(cls, req: TxRequestGeneral, pub_hex: str, sig_b64: str) -> SignedResultGeneral:
        curve = req.normalized_curve
        if curve not in cls.SUPPORTED_CURVES:
            raise ValueError(f"Unsupported curve '{req.curve}'.")
        clean_b64 = sig_b64.strip()
        sig_bytes = base64.b64decode(clean_b64)
        if len(sig_bytes) != 64:
            raise ValueError(f"Expected 64-byte signature, got {len(sig_bytes)} bytes.")

        pub_bytes = tcrypto.hex_to_bytes(pub_hex.strip())
        wire_payload = req.get_wire_payload_text()
        msg_sha256 = hashlib.sha256(wire_payload.encode("utf-8")).digest()

        if not cls._verify_raw(curve, pub_bytes, msg_sha256, sig_bytes):
            raise ValueError(f"Cryptographic signature verification failed on {curve}!")

        return SignedResultGeneral(
            curve=curve,
            is_testnet=req.is_testnet,
            curve_path=req.get_curve_path(),
            pubkey_hex=pub_hex.strip(),
            message_text=req.raw_text or "",
            timestamp_utc=(req.timestamp_utc or "").strip(),
            sha256_hex=req.compute_sha256_hex(),
            signed_wire_payload=wire_payload,
            signed_sha256_only=req.send_sha256_only,
            signature_b64=clean_b64,
            signature_hex=sig_bytes.hex(),
        )

    @staticmethod
    def save_attestation_xml(file_path: str, res: SignedResultGeneral) -> None:
        root = ET.Element("tallysafe_attestation", version="1.0")
        ET.SubElement(root, "curve").text = res.curve
        ET.SubElement(root, "network").text = "testnet" if res.is_testnet else "mainnet"
        ET.SubElement(root, "path").text = res.curve_path
        ET.SubElement(root, "pubkey").text = res.pubkey_hex
        ET.SubElement(root, "timestamp_utc").text = res.timestamp_utc
        ET.SubElement(root, "sha256").text = res.sha256_hex
        ET.SubElement(root, "sha256_only").text = "true" if res.signed_sha256_only else "false"
        ET.SubElement(root, "message").text = res.message_text
        ET.SubElement(root, "signature_b64").text = res.signature_b64
        ET.indent(root, space="  ")
        xml_out = '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(xml_out)

    @staticmethod
    def load_attestation_xml(file_path: str) -> SignedResultGeneral:
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Attestation XML file not found: {file_path}")
        tree = ET.parse(file_path)
        root = tree.getroot()
        if root is None or root.tag.lower() != "tallysafe_attestation":
            raise ValueError("Expected <tallysafe_attestation> root element.")

        curve = (root.findtext("curve") or "secp256k1").strip().lower()
        is_test = (root.findtext("network") or "mainnet").strip().lower() == "testnet"
        path = (root.findtext("path") or "").strip()
        pubkey = (root.findtext("pubkey") or "").strip()
        stamp = (root.findtext("timestamp_utc") or "").strip()
        sha_only = (root.findtext("sha256_only") or "false").strip().lower() == "true"
        msg = root.findtext("message") or ""
        sig_b64 = (root.findtext("signature_b64") or "").strip()

        probe = TxRequestGeneral(
            curve=curve, is_testnet=is_test, raw_text=msg, timestamp_utc=stamp, send_sha256_only=sha_only
        )
        sig_bytes = base64.b64decode(sig_b64)
        return SignedResultGeneral(
            curve=curve,
            is_testnet=is_test,
            curve_path=path,
            pubkey_hex=pubkey,
            message_text=msg,
            timestamp_utc=stamp,
            sha256_hex=probe.compute_sha256_hex(),
            signed_wire_payload=probe.get_wire_payload_text(),
            signed_sha256_only=sha_only,
            signature_b64=sig_b64,
            signature_hex=sig_bytes.hex(),
        )

    @classmethod
    def verify_detached(
        cls, curve: str, pub_hex: str, sig_b64: str, raw_text: str, timestamp_utc: str, sha256_only: bool
    ) -> tuple[bool, str, str]:
        norm_curve = (curve or "secp256k1").strip().lower()
        probe = TxRequestGeneral(
            curve=norm_curve, raw_text=raw_text or "", timestamp_utc=timestamp_utc or "", send_sha256_only=sha256_only
        )
        sha_hex = probe.compute_sha256_hex()
        wire_payload = probe.get_wire_payload_text()
        if not wire_payload:
            raise ValueError("Input text cannot be empty.")

        pub_bytes = tcrypto.hex_to_bytes(pub_hex.strip())
        sig_bytes = base64.b64decode(sig_b64.strip())
        if len(sig_bytes) != 64:
            raise ValueError(f"Expected 64-byte signature, got {len(sig_bytes)} bytes.")

        msg_sha256 = hashlib.sha256(wire_payload.encode("utf-8")).digest()
        valid = cls._verify_raw(norm_curve, pub_bytes, msg_sha256, sig_bytes)
        return valid, sha_hex, wire_payload
