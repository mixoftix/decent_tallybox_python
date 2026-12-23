#!/usr/bin/env python3
"""
TallyBox Multi-Chain RPC Fetchers, Exchange Rates & Broadcasters
Module: tallybox_network.py (Version 3.0)
Updated: 2026-12-23

Direct Python port of TallySafeBroadcaster.cs + legacy GPP DW/ODS endpoints:
- Family 1 (UTXO): mempool.space & litecoinspace.org UTXOs, sat/vB fees, raw tx broadcast
- Family 2 (EVM): ETH, BNB, ETC JSON-RPC batch account/fee fetcher & raw tx broadcast
- Family 3 (SOL): Solana RPC balance/blockhash/SPL ATA check, broadcast & multi-exchange quotes
- Family 5 (GPP): dmz_dw.asmx ledger history & dmz_ods.asmx order_accept / KYC endpoints

Uses Python standard library urllib/json only (zero external HTTP dependencies).

Copyright (c) 2026 shahiN Noursalehi. All rights reserved.
Licensed for academic, research, and audit purposes only (see LICENSE).
Commercial use, execution, modification, or redistribution outside this repository is prohibited.

MixofTix Was Here!
"""

import json
import math
import time
import urllib.request
import urllib.parse
import urllib.error
from dataclasses import dataclass, field
from datetime import datetime

USER_AGENT = "TallySafe-Testbench/3.0"
DEFAULT_TIMEOUT = 25

# =========================================================================
# --- 1. DATA STRUCTURES ---
# =========================================================================
@dataclass
class CoinExchangeQuote:
    symbol: str = ""
    source: str = ""
    price_usdt: float = 0.0
    price_usdc: float = 0.0
    updated_at: str = field(default_factory=lambda: datetime.now().strftime("%H:%M:%S"))

@dataclass
class BroadcastResult:
    success: bool = False
    txid_or_response: str = ""
    endpoint_used: str = ""

@dataclass
class EvmFeeRatesGwei:
    eco_max_fee: float = 1.0
    eco_prio_fee: float = 1.0
    std_max_fee: float = 2.0
    std_prio_fee: float = 1.0
    pri_max_fee: float = 3.0
    pri_prio_fee: float = 2.0

@dataclass
class UtxoItemInfo:
    txid: str = ""
    vout: int = 0
    value_sat: int = 0
    confirmed: bool = False

    def to_wire_token(self) -> str:
        return f"{self.txid}:{self.vout}:{self.value_sat}"

@dataclass
class UtxoFeeRatesSatPerVB:
    economy: int = 1
    standard: int = 2
    priority: int = 5

# =========================================================================
# --- 2. HTTP CLIENT HELPERS ---
# =========================================================================
def _http_get_text(url: str, accept: str = "application/json", timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": USER_AGENT, "Accept": accept},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")

def _http_post_bytes(url: str, body: bytes, content_type: str, timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"User-Agent": USER_AGENT, "Content-Type": content_type},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")

def _http_post_json(url: str, payload: object, timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str]:
    raw = json.dumps(payload).encode("utf-8")
    return _http_post_bytes(url, raw, "application/json", timeout=timeout)

def _http_post_form(url: str, form_str: str, timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str]:
    return _http_post_bytes(url, form_str.encode("utf-8"), "application/x-www-form-urlencoded", timeout=timeout)

# =========================================================================
# --- 3. FAMILY 1: UTXO (BTC / LTC) URL BUILDER ---
# =========================================================================
def get_utxo_base_api_url(coin_tag: str, is_testnet: bool) -> str:
    coin = coin_tag.strip().lower()
    if coin == "btc":
        host = ".".join(["mempool", "space"])
        return f"https://{host}/testnet4/api" if is_testnet else f"https://{host}/api"
    if coin == "ltc":
        host = ".".join(["litecoinspace", "org"])
        return f"https://{host}/testnet/api" if is_testnet else f"https://{host}/api"
    raise ValueError(f"Unsupported UTXO coin: '{coin_tag}'")

def fetch_utxos_and_fees(coin_tag: str, is_testnet: bool, address: str) -> tuple[list[UtxoItemInfo], int, UtxoFeeRatesSatPerVB]:
    base_api = get_utxo_base_api_url(coin_tag, is_testnet)
    utxo_url = f"{base_api}/address/{address.strip()}/utxo"
    fee_url = f"{base_api}/v1/fees/recommended"

    status, body = _http_get_text(utxo_url)
    if status < 200 or status >= 300 or not body.lstrip().startswith("["):
        preview = body[:100].replace("\r", "").replace("\n", " ")
        raise RuntimeError(f"HTTP {status} from {utxo_url} -> {preview}")

    raw_list = json.loads(body)
    all_utxos: list[UtxoItemInfo] = []
    total_sat = 0

    for item in raw_list:
        txid = str(item.get("txid", ""))
        vout = int(item.get("vout", 0))
        val = int(item.get("value", 0))
        st = item.get("status", {})
        confirmed = bool(st.get("confirmed", False)) if isinstance(st, dict) else False
        all_utxos.append(UtxoItemInfo(txid=txid, vout=vout, value_sat=val, confirmed=confirmed))
        total_sat += val

    all_utxos.sort(key=lambda u: u.value_sat, reverse=True)

    fees = UtxoFeeRatesSatPerVB(economy=1, standard=2, priority=5)
    try:
        f_status, f_body = _http_get_text(fee_url)
        if 200 <= f_status < 300:
            fdata = json.loads(f_body)
            eco = max(1, int(math.ceil(float(fdata.get("hourFee", 1)))))
            std = max(eco, int(math.ceil(float(fdata.get("halfHourFee", 2)))))
            pri = max(std, int(math.ceil(float(fdata.get("fastestFee", 5)))))
            fees = UtxoFeeRatesSatPerVB(economy=eco, standard=std, priority=pri)
    except Exception:
        pass

    return all_utxos, total_sat, fees

def calculate_utxo_fee(input_count: int, total_selected_in_sat: int, send_out_sat: int, rate_sat_per_vb: int) -> tuple[int, int, bool]:
    n_in = max(1, min(3, input_count))
    rate = max(1, rate_sat_per_vb)

    vbytes_2out = int(math.ceil(10.5 + (68 * n_in) + (31 * 2)))
    fee_2out = vbytes_2out * rate
    if total_selected_in_sat >= send_out_sat + fee_2out + 546:
        return fee_2out, vbytes_2out, True

    vbytes_1out = int(math.ceil(10.5 + (68 * n_in) + 31))
    fee_1out = vbytes_1out * rate
    return fee_1out, vbytes_1out, False

def broadcast_utxo(coin_tag: str, is_testnet: bool, signed_raw_tx_hex: str, custom_url: str = "") -> BroadcastResult:
    url = custom_url.strip() if custom_url.strip() else f"{get_utxo_base_api_url(coin_tag, is_testnet)}/tx"
    status, resp_text = _http_post_bytes(url, signed_raw_tx_hex.strip().encode("utf-8"), "text/plain")
    return BroadcastResult(
        success=(200 <= status < 300),
        txid_or_response=resp_text.strip(),
        endpoint_used=url,
    )
# =========================================================================
# --- 4. FAMILY 2: EVM (ETH / BNB / ETC) URL BUILDER ---
# =========================================================================
def get_default_evm_rpc_url(coin_tag: str, is_testnet: bool) -> str:
    key = (coin_tag.strip().lower(), is_testnet)
    hosts = {
        ("eth", False): ".".join(["ethereum-rpc", "publicnode", "com"]),
        ("eth", True): ".".join(["ethereum-sepolia-rpc", "publicnode", "com"]),
        ("bnb", False): ".".join(["bsc-dataseed", "bnbchain", "org"]),
        ("bnb", True): ".".join(["data-seed-prebsc-1-s1", "bnbchain", "org"]) + ":8545",
        ("etc", False): ".".join(["etc", "etcdesktop", "com"]),
        ("etc", True): ".".join(["rpc", "mordor", "etccooperative", "org"]),
    }
    if key not in hosts:
        raise ValueError(f"Unsupported EVM coin tag: '{coin_tag}'")
    return "https://" + hosts[key]

def fetch_evm_account_and_fees(coin_tag: str, is_testnet: bool, address: str) -> tuple[int, int, EvmFeeRatesGwei]:
    """
    Single-call JSON-RPC batch returning (nonce, balance_wei, EvmFeeRatesGwei).
    """
    rpc_url = get_default_evm_rpc_url(coin_tag, is_testnet)
    coin = coin_tag.strip().lower()
    is_etc = (coin == "etc")

    batch = [
        {"jsonrpc": "2.0", "method": "eth_getTransactionCount", "params": [address.strip(), "pending"], "id": 1},
        {"jsonrpc": "2.0", "method": "eth_getBalance", "params": [address.strip(), "latest"], "id": 2},
        {"jsonrpc": "2.0", "method": "eth_gasPrice", "params": [], "id": 3},
    ]
    if not is_etc:
        batch.append({"jsonrpc": "2.0", "method": "eth_maxPriorityFeePerGas", "params": [], "id": 4})

    status, resp_text = _http_post_json(rpc_url, batch)
    if status < 200 or status >= 300:
        raise RuntimeError(f"HTTP {status} from {rpc_url} -> {resp_text[:120]}")

    results = json.loads(resp_text)
    nonce_hex, bal_hex, gas_hex, prio_hex = "0x0", "0x0", "0x3b9aca00", "0x3b9aca00"
    for item in results:
        if "error" in item:
            continue
        rid = item.get("id")
        res = item.get("result") or "0x0"
        if rid == 1:
            nonce_hex = res
        elif rid == 2:
            bal_hex = res
        elif rid == 3:
            gas_hex = res
        elif rid == 4:
            prio_hex = res

    nonce = int(nonce_hex, 16)
    bal_wei = int(bal_hex, 16)
    gas_price_wei = int(gas_hex, 16)
    prio_wei = 0 if is_etc else int(prio_hex, 16)

    gas_gwei = max(1.0, round(gas_price_wei / 1e9, 2))
    prio_gwei = 0.0 if is_etc else max(1.0, min(25.0, round(prio_wei / 1e9, 2)))

    if is_etc:
        fees = EvmFeeRatesGwei(
            eco_max_fee=max(1.0, math.ceil(gas_gwei)),
            eco_prio_fee=0.0,
            std_max_fee=max(1.0, math.ceil(gas_gwei * 1.15)),
            std_prio_fee=0.0,
            pri_max_fee=max(2.0, math.ceil(gas_gwei * 1.40)),
            pri_prio_fee=0.0,
        )
    elif coin == "bnb":
        eco = max(1.0, math.ceil(gas_gwei))
        std = max(1.0, math.ceil(gas_gwei * 1.15))
        pri = max(2.0, math.ceil(gas_gwei * 1.40))
        fees = EvmFeeRatesGwei(eco, eco, std, std, pri, pri)
    else:
        base_approx = max(1.0, gas_gwei - prio_gwei)
        eco_p = max(1.0, math.floor(prio_gwei))
        std_p = max(1.0, math.ceil(prio_gwei))
        pri_p = max(2.0, math.ceil(prio_gwei * 1.5))
        fees = EvmFeeRatesGwei(
            eco_max_fee=math.ceil(base_approx * 1.15) + eco_p,
            eco_prio_fee=eco_p,
            std_max_fee=math.ceil(base_approx * 1.35) + std_p,
            std_prio_fee=std_p,
            pri_max_fee=math.ceil(base_approx * 1.75) + pri_p,
            pri_prio_fee=pri_p,
        )

    return nonce, bal_wei, fees

def broadcast_evm(coin_tag: str, is_testnet: bool, signed_raw_tx_hex: str, custom_rpc_url: str = "") -> BroadcastResult:
    rpc_url = custom_rpc_url.strip() if custom_rpc_url.strip() else get_default_evm_rpc_url(coin_tag, is_testnet)
    hex_pref = signed_raw_tx_hex.strip()
    if not hex_pref.lower().startswith("0x"):
        hex_pref = "0x" + hex_pref

    rpc_body = {"jsonrpc": "2.0", "method": "eth_sendRawTransaction", "params": [hex_pref], "id": 1}
    status, resp_text = _http_post_json(rpc_url, rpc_body)
    if status < 200 or status >= 300:
        return BroadcastResult(False, f"HTTP {status}: {resp_text}", rpc_url)

    doc = json.loads(resp_text)
    if "error" in doc:
        return BroadcastResult(False, str(doc["error"]), rpc_url)

    return BroadcastResult(True, str(doc.get("result", resp_text)), rpc_url)

# =========================================================================
# --- 5. FAMILY 3: SOLANA (SOL / SPL) URL BUILDER ---
# =========================================================================
def get_default_sol_rpc_url(is_testnet: bool) -> str:
    host = ".".join(["api", "devnet", "solana", "com"]) if is_testnet else ".".join(["api", "mainnet-beta", "solana", "com"])
    return "https://" + host

def fetch_sol_account_and_blockhash(is_testnet: bool, address_b58: str) -> tuple[int, str]:
    rpc_url = get_default_sol_rpc_url(is_testnet)
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [address_b58.strip()]},
        {"jsonrpc": "2.0", "id": 2, "method": "getLatestBlockhash", "params": [{"commitment": "finalized"}]},
    ]
    status, resp_text = _http_post_json(rpc_url, batch)
    if status < 200 or status >= 300:
        raise RuntimeError(f"HTTP {status} from {rpc_url}: {resp_text}")

    lamports = 0
    blockhash = ""
    for item in json.loads(resp_text):
        if "error" in item:
            raise RuntimeError(f"Solana RPC error: {item['error']}")
        rid = item.get("id")
        res = item.get("result", {})
        if rid == 1:
            lamports = int(res.get("value", 0))
        elif rid == 2:
            blockhash = str(res.get("value", {}).get("blockhash", ""))

    return lamports, blockhash

def fetch_sol_spl_token_balance(is_testnet: bool, ata_address_b58: str) -> tuple[bool, int, str]:
    rpc_url = get_default_sol_rpc_url(is_testnet)
    body = {"jsonrpc": "2.0", "id": 1, "method": "getTokenAccountBalance", "params": [ata_address_b58.strip()]}
    status, resp_text = _http_post_json(rpc_url, body)
    if status < 200 or status >= 300:
        raise RuntimeError(f"HTTP {status} from {rpc_url}: {resp_text}")

    doc = json.loads(resp_text)
    if "error" in doc:
        # RPC returns -32602 when ATA does not exist on-chain yet
        return False, 0, "0.000000"

    val = doc.get("result", {}).get("value", {})
    raw_units = int(val.get("amount", "0"))
    ui_str = str(val.get("uiAmountString", raw_units))
    return True, raw_units, ui_str

def broadcast_sol(is_testnet: bool, signed_tx_b64: str) -> BroadcastResult:
    rpc_url = get_default_sol_rpc_url(is_testnet)
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "sendTransaction",
        "params": [signed_tx_b64.strip(), {"encoding": "base64", "preflightCommitment": "confirmed"}],
    }
    status, resp_text = _http_post_json(rpc_url, body)
    if status < 200 or status >= 300:
        return BroadcastResult(False, f"HTTP {status}: {resp_text}", rpc_url)

    doc = json.loads(resp_text)
    if "error" in doc:
        return BroadcastResult(False, str(doc["error"]), rpc_url)

    return BroadcastResult(True, str(doc.get("result", resp_text)), rpc_url)
# =========================================================================
# --- 6. MULTI-EXCHANGE QUOTE FETCHER (MEXC, KRAKEN, COINPAPRIKA, ETC.) ---
# =========================================================================
def fetch_coin_exchange_quote(coin_tag: str, source: str = "Auto") -> CoinExchangeQuote:
    sym = (coin_tag or "sol").strip().upper()
    src = (source or "Auto").replace("!", "").strip()

    if sym == "USDT":
        usdc_q = fetch_coin_exchange_quote("USDC", source)
        inv_usdc = round(1.0 / usdc_q.price_usdt, 4) if usdc_q.price_usdt > 0 else 1.0000
        return CoinExchangeQuote(symbol="USDT", source=usdc_q.source, price_usdt=1.0000, price_usdc=inv_usdc)

    order = ["MEXC", "Kraken", "CoinPaprika", "CryptoCompare", "KuCoin", "Binance"] if src.lower() == "auto" else [src]
    usdt_rate = 0.0
    usdc_rate = 0.0
    used_source = src

    for provider in order:
        p_low = provider.lower()
        try:
            if p_low == "cryptocompare":
                h = ".".join(["min-api", "cryptocompare", "com"])
                st, txt = _http_get_text(f"https://{h}/data/price?fsym={sym}&tsyms=USDT,USDC", timeout=10)
                if 200 <= st < 300:
                    d = json.loads(txt)
                    usdt_rate = float(d.get("USDT", 0.0))
                    usdc_rate = float(d.get("USDC", 0.0))

            elif p_low == "coinpaprika":
                cp_map = {
                    "ETH": "eth-ethereum", "BNB": "bnb-binance-coin", "ETC": "etc-ethereum-classic",
                    "BTC": "btc-bitcoin", "LTC": "ltc-litecoin", "SOL": "sol-solana", "EURC": "eurc-euro-coin",
                }
                if sym in cp_map:
                    h = ".".join(["api", "coinpaprika", "com"])
                    st, txt = _http_get_text(f"https://{h}/v1/tickers/{cp_map[sym]}", timeout=10)
                    if 200 <= st < 300:
                        usd = round(float(json.loads(txt)["quotes"]["USD"]["price"]), 4)
                        usdt_rate = usd
                        usdc_rate = usd

            elif p_low == "kucoin":
                h = ".".join(["api", "kucoin", "com"])
                base = f"https://{h}/api/v1/market/orderbook/level1?symbol="
                st1, t1 = _http_get_text(f"{base}{sym}-USDT", timeout=10)
                if 200 <= st1 < 300:
                    d1 = json.loads(t1).get("data")
                    if isinstance(d1, dict) and d1.get("price"):
                        usdt_rate = float(d1["price"])
                st2, t2 = _http_get_text(f"{base}{sym}-USDC", timeout=10)
                if 200 <= st2 < 300:
                    d2 = json.loads(t2).get("data")
                    if isinstance(d2, dict) and d2.get("price"):
                        usdc_rate = float(d2["price"])

            elif p_low in ("binance", "mexc"):
                h = ".".join(["api", "binance", "com"]) if p_low == "binance" else ".".join(["api", "mexc", "com"])
                base = f"https://{h}/api/v3/ticker/price?symbol="
                st1, t1 = _http_get_text(f"{base}{sym}USDT", timeout=10)
                if 200 <= st1 < 300:
                    usdt_rate = float(json.loads(t1).get("price", 0.0))
                st2, t2 = _http_get_text(f"{base}{sym}USDC", timeout=10)
                if 200 <= st2 < 300:
                    usdc_rate = float(json.loads(t2).get("price", 0.0))

            elif p_low == "kraken":
                h = ".".join(["api", "kraken", "com"])
                base = f"https://{h}/0/public/Ticker?pair="
                st1, t1 = _http_get_text(f"{base}{sym}USDT", timeout=10)
                if 200 <= st1 < 300:
                    res = json.loads(t1).get("result", {})
                    for v in res.values():
                        usdt_rate = float(v["c"][0])
                pair2 = "EURCUSD" if sym == "EURC" else f"{sym}USDC"
                st2, t2 = _http_get_text(f"{base}{pair2}", timeout=10)
                if 200 <= st2 < 300:
                    res2 = json.loads(t2).get("result", {})
                    for v in res2.values():
                        usdc_rate = float(v["c"][0])
        except Exception:
            pass

        if usdt_rate > 0.0 or usdc_rate > 0.0:
            used_source = provider
            break

    if sym == "USDC" and usdc_rate <= 0.0:
        usdc_rate = 1.0000
    if usdc_rate <= 0.0:
        usdc_rate = usdt_rate
    if usdt_rate <= 0.0:
        usdt_rate = usdc_rate

    return CoinExchangeQuote(symbol=sym, source=used_source, price_usdt=usdt_rate, price_usdc=usdc_rate)

# =========================================================================
# --- 7. FAMILY 5: GPP (TLC / 2ZR) DW, ODS & KYC ENDPOINTS ---
# =========================================================================
GPP_GRAPH_ODS_HOSTS = {
    "gpp_mars.mixoftix.net": "gpp_mars_ws.mixoftix.net",
    "gpp_venus.mixoftix.net": "gpp_venus_ws.mixoftix.net",
    "gpp_pluto.mixoftix.net": "gpp_pluto_ws.mixoftix.net",
}

def resolve_gpp_ods_host(graph_from_domain: str, custom_ods_host: str = "") -> str:
    if custom_ods_host.strip():
        return custom_ods_host.strip()
    clean = graph_from_domain.strip()
    for k, v in GPP_GRAPH_ODS_HOSTS.items():
        if k.lower() == clean.lower():
            return v
    dot_idx = clean.find(".")
    return (clean[:dot_idx] + "_ws" + clean[dot_idx:]) if dot_idx > 0 else clean

def fetch_gpp_balances(graph_from_domain: str, wallet_address: str, protocol: str = "http") -> dict[str, str]:
    """Query dmz_dw.asmx/ledger_history and return {SYMBOL: '0.00000000'}."""
    dom = graph_from_domain.strip()
    url = f"{protocol}://{dom}/dmz_dw.asmx/ledger_history"
    form = (
        f"app_name=tallybox&app_version=2.0"
        f"&in_graph={urllib.parse.quote(dom)}"
        f"&wallet_address={urllib.parse.quote(wallet_address.strip())}"
    )
    status, text = _http_post_form(url, form)
    if status < 200 or status >= 300:
        raise RuntimeError(f"HTTP {status} from {url}: {text[:120]}")

    parts = text.split("~")
    balances: dict[str, str] = {}
    for i in range(6, len(parts) - 1, 2):
        sym = parts[i].strip().upper()
        amt_s = parts[i + 1].strip()
        if sym and amt_s:
            try:
                balances[sym] = f"{float(amt_s):.8f}"
            except ValueError:
                pass
    return balances

def fetch_gpp_history_detail(graph_from_domain: str, wallet_address: str, currency: str, protocol: str = "http") -> tuple[str, list[dict]]:
    """Query dmz_dw.asmx/ledger_history_detail and return (current_balance, records)."""
    dom = graph_from_domain.strip()
    url = f"{protocol}://{dom}/dmz_dw.asmx/ledger_history_detail"
    form = (
        f"app_name=tallybox&app_version=2.0"
        f"&in_graph={urllib.parse.quote(dom)}"
        f"&wallet_address={urllib.parse.quote(wallet_address.strip())}"
        f"&currency_name={urllib.parse.quote(currency.strip().upper())}"
    )
    status, text = _http_post_form(url, form)
    if status < 200 or status >= 300:
        raise RuntimeError(f"HTTP {status} from {url}: {text[:120]}")

    raw = text.strip()
    if not raw or raw.startswith("error~"):
        return "0.00000000", []

    parts = raw.split("#")
    header_fields = parts[0].split("^")
    cur_bal = header_fields[2] if len(header_fields) > 2 else "0.00000000"

    records: list[dict] = []
    for rec in parts:
        rec = rec.strip()
        if not rec:
            continue
        fields = rec.split("^")
        if len(fields) >= 3 and fields[0].startswith("gpp_"):
            continue
        if len(fields) >= 5:
            records.append({
                "tnx_type": fields[0],
                "tnx_id": fields[1],
                "currency_amount": fields[2],
                "left_amount": fields[3],
                "hash_of_book": fields[4],
            })
    return cur_bal, records

def broadcast_gpp(broadcast_order_csv: str, protocol: str = "http", custom_ods_host: str = "") -> BroadcastResult:
    parts = broadcast_order_csv.strip().split("~")
    if len(parts) < 22:
        raise ValueError("Invalid GPP BroadcastOrderCsv format (expected 22 tilde-delimited fields).")

    graph_from = parts[3]
    # URL-encode only parts[19] (the_sign) inside order_csv
    parts[19] = urllib.parse.quote(parts[19])
    quoted_csv = "~".join(parts)

    ods_host = resolve_gpp_ods_host(graph_from, custom_ods_host)
    url = f"{protocol}://{ods_host}/dmz_ods.asmx/order_accept"
    form = f"app_name=tallybox&app_version=2.0&order_csv={quoted_csv}"

    status, resp_text = _http_post_form(url, form, timeout=30)
    ok = (200 <= status < 300) and resp_text.strip().lower().startswith("pending~200~")
    return BroadcastResult(success=ok, txid_or_response=resp_text.strip(), endpoint_used=url)

def gpp_kyc_generate(graph_from_domain: str, national_id: str, mobile_number: str, protocol: str = "http") -> str:
    ods_host = resolve_gpp_ods_host(graph_from_domain)
    url = f"{protocol}://{ods_host}/dmz_ods.asmx/kyc_generate"
    form = (
        f"app_name=tallybox&app_version=2.0"
        f"&national_id={urllib.parse.quote(national_id.strip())}"
        f"&mobile_number={urllib.parse.quote(mobile_number.strip())}"
    )
    status, text = _http_post_form(url, form)
    if status < 200 or status >= 300:
        raise RuntimeError(f"HTTP {status}: {text}")
    return text.strip()

def gpp_kyc_accept(graph_from_domain: str, national_id: str, wallet_addr: str, pubkey_b58: str, sig_b64: str, protocol: str = "http") -> str:
    ods_host = resolve_gpp_ods_host(graph_from_domain)
    url = f"{protocol}://{ods_host}/dmz_ods.asmx/kyc_accept"
    form = (
        f"app_name=tallybox&app_version=2.0"
        f"&national_id={urllib.parse.quote(national_id.strip())}"
        f"&wallet_2_kyc={urllib.parse.quote(wallet_addr.strip())}"
        f"&wallet_pubkey={urllib.parse.quote(pubkey_b58.strip())}"
        f"&sign_4_kyc={urllib.parse.quote(sig_b64.strip())}"
    )
    status, text = _http_post_form(url, form)
    if status < 200 or status >= 300:
        raise RuntimeError(f"HTTP {status}: {text}")
    return text.strip()
