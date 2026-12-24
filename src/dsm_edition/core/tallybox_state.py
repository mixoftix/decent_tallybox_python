#!/usr/bin/env python3
"""
TallyBox Network Endpoints & GPP Graph Manifest Manager
Module: core/tallybox_state.py (Version 3.0)
Updated: 2026-12-24

Manages 'tallybox_wallet_endpoints.xml' as the single configuration source for:
- RPC / API endpoints (<network_endpoints>/<mainnet|testnet>) using protocol + pure domains
  (or complete URLs if explicitly specified with http:// or https://).
- Exchange quote templates (<exchanges>).
- GPP graph domains, zones, and supported tokens (<gpp>/<graph .../>).
- Automatic template generation when 'tallybox_wallet_endpoints.xml' is not present.

Copyright (c) 2026 shahiN Noursalehi. All rights reserved.
Licensed for academic, research, and audit purposes only (see LICENSE).
Commercial use, execution, modification, or redistribution outside this repository is prohibited.

MixofTix Was Here!
"""

import os
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

DEFAULT_ENDPOINTS_FILE = "tallybox_wallet_endpoints.xml"
UTC_FMT = "%Y-%m-%d %H:%M UTC"

def now_utc_str() -> str:
    return datetime.now(timezone.utc).strftime(UTC_FMT)

def _indent_xml(elem: ET.Element, level: int = 0) -> None:
    i = "\n" + level * "  "
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = i + "  "
        if not elem.tail or not elem.tail.strip():
            elem.tail = i
        for child in elem:
            _indent_xml(child, level + 1)
        if not elem.tail or not elem.tail.strip():
            elem.tail = i
    else:
        if level and (not elem.tail or not elem.tail.strip()):
            elem.tail = i

def resolve_endpoint_url(protocol: str, domain_or_url: str) -> str:
    raw = (domain_or_url or "").strip()
    if not raw:
        return ""
    low = raw.lower()
    if low.startswith("http://") or low.startswith("https://"):
        return raw
    proto = (protocol or "https").strip().rstrip(":/")
    return f"{proto}://{raw}"

def _build_default_endpoints_tree() -> ET.ElementTree:
    stamp = now_utc_str()
    root = ET.Element("tallybox_wallet_endpoints", version="3.0", updated_utc=stamp)
    net_ep = ET.SubElement(root, "network_endpoints")

    # Mainnet endpoints
    mn = ET.SubElement(net_ep, "mainnet")
    utxo_m = ET.SubElement(mn, "utxo", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(utxo_m, "endpoint", coin="btc", base_url=".".join(["mempool", "space"]) + "/api")
    ET.SubElement(utxo_m, "endpoint", coin="ltc", base_url=".".join(["litecoinspace", "org"]) + "/api")

    evm_m = ET.SubElement(mn, "evm", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(evm_m, "endpoint", coin="eth", rpc_url=".".join(["ethereum-rpc", "publicnode", "com"]))
    ET.SubElement(evm_m, "endpoint", coin="bnb", rpc_url=".".join(["bsc-dataseed", "bnbchain", "org"]))
    ET.SubElement(evm_m, "endpoint", coin="etc", rpc_url=".".join(["etc", "etcdesktop", "com"]))

    sol_m = ET.SubElement(mn, "sol", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(sol_m, "endpoint", rpc_url=".".join(["api", "mainnet-beta", "solana", "com"]))

    zkl_m = ET.SubElement(mn, "zkl", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(zkl_m, "endpoint", coin="azm", rpc_url="")

    gpp_m = ET.SubElement(mn, "gpp", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="http")
    ET.SubElement(gpp_m, "graph", domain="gpp_mars.mixoftix.net", ods_host="gpp_mars_ws.mixoftix.net", zone="Mars", tokens="TLC,2ZR")
    ET.SubElement(gpp_m, "graph", domain="gpp_venus.mixoftix.net", ods_host="gpp_venus_ws.mixoftix.net", zone="Venus", tokens="TLC")
    ET.SubElement(gpp_m, "graph", domain="gpp_pluto.mixoftix.net", ods_host="gpp_pluto_ws.mixoftix.net", zone="Pluto", tokens="TLC")

    # Testnet endpoints
    tn = ET.SubElement(net_ep, "testnet")
    utxo_t = ET.SubElement(tn, "utxo", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(utxo_t, "endpoint", coin="btc", base_url=".".join(["mempool", "space"]) + "/testnet4/api")
    ET.SubElement(utxo_t, "endpoint", coin="ltc", base_url=".".join(["litecoinspace", "org"]) + "/testnet/api")

    evm_t = ET.SubElement(tn, "evm", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(evm_t, "endpoint", coin="eth", rpc_url=".".join(["ethereum-sepolia-rpc", "publicnode", "com"]))
    ET.SubElement(evm_t, "endpoint", coin="bnb", rpc_url=".".join(["data-seed-prebsc-1-s1", "bnbchain", "org"]) + ":8545")
    ET.SubElement(evm_t, "endpoint", coin="etc", rpc_url=".".join(["rpc", "mordor", "etccooperative", "org"]))

    sol_t = ET.SubElement(tn, "sol", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(sol_t, "endpoint", rpc_url=".".join(["api", "devnet", "solana", "com"]))

    zkl_t = ET.SubElement(tn, "zkl", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(zkl_t, "endpoint", coin="azm", rpc_url="")

    gpp_t = ET.SubElement(tn, "gpp", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(gpp_t, "graph", domain="gpp_test.mixoftix.net", ods_host="gpp_test_ws.mixoftix.net", zone="Testnet", tokens="TLC,2ZR")

    # Exchanges
    exch = ET.SubElement(net_ep, "exchanges", default_source="Auto", updated_utc=stamp, manifest_url="wallet.mixoftix.net", protocol="https")
    ET.SubElement(exch, "exchange", name="MEXC", ticker_url=".".join(["api", "mexc", "com"]) + "/api/v3/ticker/price?symbol={PAIR}")
    ET.SubElement(exch, "exchange", name="Kraken", ticker_url=".".join(["api", "kraken", "com"]) + "/0/public/Ticker?pair={PAIR}")
    ET.SubElement(exch, "exchange", name="CoinPaprika", ticker_url=".".join(["api", "coinpaprika", "com"]) + "/v1/tickers/{ID}")
    ET.SubElement(exch, "exchange", name="CryptoCompare", ticker_url=".".join(["min-api", "cryptocompare", "com"]) + "/data/price?fsym={SYM}&tsyms=USDT,USDC")
    ET.SubElement(exch, "exchange", name="KuCoin", ticker_url=".".join(["api", "kucoin", "com"]) + "/api/v1/market/orderbook/level1?symbol={SYM}-{QUOTE}")
    ET.SubElement(exch, "exchange", name="Binance", ticker_url=".".join(["api", "binance", "com"]) + "/api/v3/ticker/price?symbol={PAIR}")

    return ET.ElementTree(root)

class TallyBoxEndpointManager:
    def __init__(self, xml_path: str = DEFAULT_ENDPOINTS_FILE):
        self.xml_path = xml_path
        self.ensure_endpoints_xml()

    def ensure_endpoints_xml(self) -> None:
        if not os.path.exists(self.xml_path):
            tree = _build_default_endpoints_tree()
            root = tree.getroot()
            _indent_xml(root)
            xml_str = '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")
            with open(self.xml_path, "w", encoding="utf-8") as f:
                f.write(xml_str)

    def _read_tree(self) -> ET.ElementTree:
        self.ensure_endpoints_xml()
        return ET.parse(self.xml_path)

    @staticmethod
    def _net_tag(is_testnet: bool) -> str:
        return "testnet" if is_testnet else "mainnet"

    def get_family_endpoint_url(self, is_testnet: bool, family: str, coin_tag: str = "") -> str:
        tree = self._read_tree()
        net = self._net_tag(is_testnet)
        fam_el = tree.getroot().find(f"network_endpoints/{net}/{family.lower()}")
        if fam_el is None:
            return ""
        proto = fam_el.attrib.get("protocol", "https")
        ep = fam_el.find(f"endpoint[@coin='{coin_tag.lower()}']") if coin_tag else fam_el.find("endpoint")
        if ep is None:
            return ""
        raw_host = ep.attrib.get("base_url") or ep.attrib.get("rpc_url") or ""
        return resolve_endpoint_url(proto, raw_host)

    def get_exchange_endpoints(self) -> list[dict]:
        tree = self._read_tree()
        ex_root = tree.getroot().find("network_endpoints/exchanges")
        if ex_root is None:
            return []
        proto = ex_root.attrib.get("protocol", "https")
        out = []
        for ex in ex_root.findall("exchange"):
            name = ex.attrib.get("name", "")
            raw_u = ex.attrib.get("ticker_url", "")
            if name and raw_u:
                out.append({"name": name, "url_template": resolve_endpoint_url(proto, raw_u)})
        return out

    def get_gpp_graphs(self, is_testnet: bool, coin_tag: str = "") -> list[dict]:
        tree = self._read_tree()
        net = self._net_tag(is_testnet)
        gpp_el = tree.getroot().find(f"network_endpoints/{net}/gpp")
        if gpp_el is None:
            return []
        proto = gpp_el.attrib.get("protocol", "https")
        want_coin = coin_tag.strip().upper()
        results = []
        for g in gpp_el.findall("graph"):
            dom = g.attrib.get("domain", "").strip()
            ods = g.attrib.get("ods_host", "").strip()
            zone = g.attrib.get("zone", dom).strip()
            toks_raw = g.attrib.get("tokens", "TLC").strip().upper()
            tok_list = [t.strip() for t in toks_raw.split(",") if t.strip()]
            if want_coin and want_coin not in tok_list:
                continue
            results.append({
                "domain": dom,
                "ods_host": ods,
                "zone": zone,
                "tokens": tok_list,
                "protocol": proto,
            })
        return results
