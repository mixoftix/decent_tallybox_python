# Decent TallyBox — Python Edition

Source-available desktop vault provisioning and multi-chain hardware/software wallet suite for the **TallySafe / TallyBox** ecosystem.

- **License:** Proprietary — Academic, Research & Audit Only (see [`LICENSE`](LICENSE))
- **Author:** shahiN Noursalehi ([MixofTix](https://mixoftix.net))

![TallyBox v3.0 CLI / Vault Selection](tallybox_py_1.png)
![TallyBox v3.0 CLI / Vault_HARD Preview](tallybox_py_2.png)

---

## Repository Structure

```text
decent_tallybox_python/
├── .gitattributes
├── .gitignore
├── LICENSE
├── README.md
└── src/
    ├── dsm_edition/                  # v3.0 — Double-Scrambled-Map (DSM-TSV3) & Multi-Chain Wallet
    │   ├── tallybox_entropy_3_0.py   # DSM-TSV3 Vault_XML Provisioning, Q.C. & 4KB Simulator Export
    │   ├── tallybox_wallet_3_0.py    # Unified Multi-Chain Wallet CLI (Vault_XML & Vault_Hard)
    │   └── core/
    │       ├── __init__.py
    │       ├── tallybox_crypto.py    # Keccak-256, RIPEMD-160, Bech32, Base58, RLP & ECC/NN251
    │       ├── tallybox_signer.py    # Unified Wire Signer (Hardware HID/CDC + Virtual XML OLED)
    │       ├── tallybox_network.py   # Multi-chain RPC fetchers, broadcasters & exchange quotes
    │       ├── tallybox_state.py     # XML network endpoint & GPP graph manifest manager
    │       └── tallybox_builders.py  # Builders & verifiers for 5 coin families + Free Sign/Verify XML
    └── legacy_edition/               # v2.9x — Classic AES-256-CBC Single-Chain GPP Scripts
        ├── tallybox_creation_2_934.py
        └── tallybox_transaction_2_957.py
```

---

## 1. DSM Edition (`src/dsm_edition/` — v3.0)

The v3.0 edition implements the **Double-Scrambled-Map (`DSM-TSV3`)** storage protocol and a unified `#`-terminated wire-frame signer interface across **5 blockchain families**.

### Dual-Mode Unified Signer (`Vault_Hard` & `Vault_XML`)
- **`Vault_Hard` (STM32 Hardware Wallet):** Connects to **TallySafe Direct (`VID:0x0483, PID:0x5741`)** or **TallyGate (`PID:0x5740`)** via **Custom HID** or **USB CDC Serial**, requiring physical `[ACP]` button confirmation on the device OLED.
- **`Vault_XML` (DSM-TSV3 Software Vault):** Unlocks a host-bound `.xml` vault (`M4` hardware/OS binding) in RAM using an anti-keylogger 3-zone hex wheel (`F1..F4` / `< + - =`), renders a 21×5 **Virtual OLED** (`[ACP] [EXP] [REJ]`), derives domain keys via `PBKDF2-HMAC-SHA256(entropy, domain_path, 2048)`, and zeroizes process memory on exit.

### Supported Coin Families (Mainnet & Testnet)
1. **Family 1 — UTXO (`secp256k1` Native SegWit P2WPKH):** `BTC`, `LTC` (1–3 UTXO selection, live `sat/vB` fee tiers, auto self-change $\ge 546$ sat)
2. **Family 2 — EVM (`secp256k1`):** `ETH`, `BNB` (EIP-1559 Type-2), `ETC` (Legacy EIP-155)
3. **Family 3 — SOL (`Ed25519`):** `SOL` (150B transfer), `USDC`, `EURC`, `USDT` (214B `TransferChecked` & 320B idempotent `+ATA` creation)
4. **Family 4 — ZKL (`nnmod251 | zklock168`):** `AZM` zero-fee session lock rotation ($A_n \rightarrow A_{n+1}$)
5. **Family 5 — GPP (`secp256r1` DAG):** `GPP`, `IRR`, `2ZR` (`dmz_dw.asmx` balance/history & `dmz_ods.asmx` parcel broadcast)
6. **Free Sign & Free Verify (`secp256k1`, `secp256r1`, `ed25519`):** Timestamped message/invoice signing (`[ACP]`), portable `<tallysafe_attestation>` XML export/import, and dual Host + Hardware/Virtual OLED **`Sign Check`** verification (`verify~`)

### Usage (`src/dsm_edition/`)
```bash
pip install cryptography hidapi pyserial
cd src/dsm_edition

# Step 1: Create, configure, or audit a DSM-TSV3 XML vault
python tallybox_entropy_3_0.py

# Step 2: Launch the multi-chain wallet (Vault_XML or Vault_Hard)
python tallybox_wallet_3_0.py
```

- **Network Configuration (`tallybox_wallet_endpoints.xml`):** Automatically generated on first launch to store RPC/API endpoints, exchange price providers, and GPP graph manifests (`Mars` for `GPP`; `Testnet` for `GPP`, `IRR`, `2ZR`) with per-token routing—edit this XML file anytime to point to custom RPC nodes or private endpoints without modifying Python code.

---

## 2. Legacy Edition (`src/legacy_edition/` — v2.9x)

Archived for audit and reference against early TallyBox DAG wallets (`boxB...` addresses on `gpp_mars` / `gpp_venus` / `gpp_pluto`):
- **`tallybox_creation_2_934.py`:** Generates a standalone `secp256r1` keypair, derives a TallyBox address (`boxB...`), and encrypts the private key into an XML file using `AES-256-CBC`.
- **`tallybox_transaction_2_957.py`:** Loads a legacy AES-256-CBC XML wallet to view GPP balances/history, sign offline `secp256r1` DER transfer parcels, complete KYC, and broadcast to `dmz_ods.asmx`.

---

## Security Notice & `Vault_XML` Disclaimer

- **Recommended Role (`Vault_XML` vs. `Vault_Hard`):** `Vault_XML` is intended primarily for **Testnet validation, protocol research, and offline auditing** (and defaults to Testnet in the CLI). For Mainnet custody, use **`Vault_Hard`** (STM32 TallySafe hardware), where private keys remain isolated inside dedicated microcontroller silicon and require physical button confirmation (`[ACP]`).
- **Strict Host Hardware & OS Binding:** Under `M4` binding mode, `DSM-TSV3` derives decryption keys from your machine's SMBIOS UUID, motherboard serial, CPU ID, OS machine ID, and user SID. **Replacing hardware, reinstalling/migrating your OS, or copying the `.xml` file to a different computer will render the vault undecryptable.** Always keep an offline physical backup of your raw 64–256 hex recovery entropy.
- **Host Environment Risk:** Although `Vault_XML` implements an anti-keylogger 3-zone hex wheel and overwrites session buffers on exit, running a software vault on a general-purpose operating system carries inherent host-level risks (malware, memory dumps, or OS swap files) that do not apply to dedicated hardware wallets.

---

## Acknowledgements

- Special thanks to **Gemini (by Google)**, for its collaborative assistance in building TallyBox 3.0, DSM Edition.

---

## License & Terms

Copyright (c) 2026 shahiN Noursalehi. All rights reserved.  
This repository is provided strictly for **academic, research, and security audit purposes**. Forking and submitting public pull requests is permitted, but running, modifying, distributing, or using this code outside this repository is prohibited without explicit permission. See [`LICENSE`](LICENSE) for full terms.
