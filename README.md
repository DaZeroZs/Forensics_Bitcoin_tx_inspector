# ₿ Bitcoin Transaction Inspector

**A comprehensive Bitcoin transaction analyzer that decodes, explains, and audits raw transactions.**

Not just a decoder — an **educational tool** that explains every field, every script, every signature in plain language. Built for learning, analysis, and forensic inspection.

![Python](https://img.shields.io/badge/Python-3.8+-blue)
![Dependencies](https://img.shields.io/badge/Dependencies-None-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

---

## Features

### 🔍 Transaction Decoding
- Full binary parsing of **Legacy** and **SegWit** transactions
- All script types: **P2PK**, **P2PKH**, **P2SH**, **P2WPKH**, **P2WSH**, **P2TR** (Taproot)
- **P2SH-wrapped SegWit** (P2SH-P2WPKH, P2SH-P2WSH) — both layers explained
- Address derivation: **Base58Check**, **Bech32**, **Bech32m** — pure Python, no dependencies
- OP_RETURN data decoding (UTF-8 + hex)

### 📖 Script Explanation
- **Step-by-step script execution** in plain language (German)
- Every push is **semantically classified**: `<sig:ECDSA/SIGHASH_ALL [72B]>`, `<pubkey:compressed [33B]>`
- Implicit scripts explained: "This script is NOT stored in the transaction — the node reconstructs it automatically"
- Covers all execution paths: P2PKH verification, P2SH unwrapping, SegWit witness, Taproot key/script path

### 🛡️ Signature & SIGHASH Analysis
- **ECDSA (DER)** and **Schnorr** signature detection
- All **8 SIGHASH combinations** individually assessed with risk notes
- **SIGHASH Coverage Map**: visual display of which TX fields each signature protects
- **SIGHASH_SINGLE bug** detection with correct explanation (constant hash `0x01`, not "trivially valid")
- Taproot vs Legacy distinction for SIGHASH_SINGLE
- Context-aware Schnorr detection (Key Path vs possible Script Path item)

### 🔐 Script Auditing (18 checks)
- Empty ScriptPubKey (anyone can spend!)
- Non-standard scripts
- High-S signatures (BIP-62/BIP-146 malleability)
- Uncompressed public keys
- Dust outputs (<546 sats)
- SegWit inputs with non-empty ScriptSig
- Truncated/corrupt push data with warnings
- Multisig analysis (m-of-1, m-of-n, large n, uncompressed keys)
- RedeemScript / WitnessScript extraction and analysis

### ⚡ Lightning Network Detection
- **Funding TX**: 2-of-2 multisig with compressed keys
- **HTLC**: Hash Time-Locked Contracts (OP_IF + OP_HASH160 + timelock)
- **Commitment TX**: CSV timelock patterns
- Explained in plain language with use cases

### ⚛️ Quantum Computer Risk Analysis
- Per-output risk assessment: P2PK (HIGH), P2PKH (LOW), P2TR (MEDIUM)
- Exposed public key detection through inputs
- Current state of quantum computing (qubits, timeline)
- Recommendations for migration

### 🕵️ Privacy & Wallet Fingerprinting
- **Address reuse** detection with detailed explanation (why it matters, what an observer can learn)
- **Change output heuristics** (type matching, round amounts)
- **Wallet software detection** via sequence patterns, version, locktime (Bitcoin Core, Electrum, etc.)
- **Anti-fee-sniping** detection
- **Batch transaction** / **UTXO consolidation** recognition
- **Mixed input/output types** as clustering signal
- **ECDSA nonce reuse** detection (CRITICAL: private key recoverable!)
- **Round amount** analysis
- **Sender profile** with OSINT summary

### 🏦 Address Intelligence
- Layered intelligence from multiple sources with **confidence levels**
- **OFAC SDN** sanctioned addresses (live download with `--update-intel`)
- **Exchange** hot/cold wallets (Binance, Coinbase, Kraken, Bitfinex, etc.)
- **Historical** addresses (Satoshi, Hal Finney, Mt. Gox, Silk Road)
- **Scam/Hack** addresses (Twitter Hack 2020, PlusToken, Bitcoin Savings & Trust)
- **Teaching cases** with learning points per case
- Extensible via JSON files in `/intel/` folder
- Forensic disclaimers: "Address match ≠ entity attribution"

### 📊 Fee & Size Analysis
- Fee rate classification with context (low/medium/high)
- Live mempool fee comparison (`--fetch-fee-estimates`)
- Weight/vSize calculation and explanation
- Zero-fee explanation for historical transactions

### 🌐 HTML Report
- Self-contained interactive HTML (no external dependencies)
- Dark/Light theme with persistence
- Findings card with severity badges (CRITICAL → INFO)
- Trust boundary display (local verified vs explorer API)
- Transaction flow diagram
- Collapsible sections, copy buttons, info tooltips
- Network-aware explorer links (mainnet/testnet/signet)

---

## Installation

**No dependencies required.** Pure Python 3.8+ standard library.

```bash
git clone https://github.com/YOUR_USERNAME/BitcoinInspector.git
cd BitcoinInspector
```

### First-time setup: Download intelligence data

```bash
python btc_raw_tx_inspector.py --update-intel
```

This creates the `/intel/` folder and downloads OFAC sanctioned addresses.

---

## Usage

### Basic Analysis

```bash
# Analyze a transaction by TXID (fetches from mempool.space)
python btc_raw_tx_inspector.py <txid>

# Analyze raw hex (offline, no API needed)
python btc_raw_tx_inspector.py --rawhex <hex>
```

### HTML Report

```bash
# Generate HTML report
python btc_raw_tx_inspector.py <txid> --html

# Generate and open in browser
python btc_raw_tx_inspector.py <txid> --html --open

# Custom output path
python btc_raw_tx_inspector.py <txid> --html --html-output report.html
```

### Findings Only

```bash
# Show only findings/issues
python btc_raw_tx_inspector.py <txid> --findings

# Findings as JSON (machine-readable)
python btc_raw_tx_inspector.py <txid> --findings --json

# Filter by code with jq
python btc_raw_tx_inspector.py <txid> --findings --json | jq '.[] | select(.code=="LEGACY_SIGHASH_SINGLE_BUG")'
```

### JSON Output

```bash
# Full decoded transaction as JSON
python btc_raw_tx_inspector.py <txid> --json
```

### Network Support

```bash
# Testnet
python btc_raw_tx_inspector.py <txid> --network testnet --api https://mempool.space/testnet/api

# Signet
python btc_raw_tx_inspector.py <txid> --network signet --api https://mempool.space/signet/api
```

### Advanced Options

```bash
# Compare against current mempool fee rates
python btc_raw_tx_inspector.py <txid> --fetch-fee-estimates

# Strict mode: abort on TXID mismatch
python btc_raw_tx_inspector.py <txid> --strict-txid

# Skip explorer metadata (faster, less data)
python btc_raw_tx_inspector.py <txid> --no-explorer-json

# Alternative API
python btc_raw_tx_inspector.py <txid> --api https://blockstream.info/api
```

### Intel Management

```bash
# Download/update all intelligence files
python btc_raw_tx_inspector.py --update-intel
```

---

## All Parameters Explained

| Parameter | What it does | When to use it |
|-----------|-------------|----------------|
| `txid` | The 64-character transaction ID to analyze. The tool fetches the raw transaction and metadata from the API. | This is the main input — every analysis starts with a TXID (or `--rawhex`). |
| `--rawhex <hex>` | Decode a raw transaction hex string directly, without calling any API. | When you already have the raw hex (e.g. from `bitcoin-cli getrawtransaction`), or when you want to work **offline** without internet. No fee/prevout data available in this mode. |
| `--html` | Generate a self-contained HTML report file instead of terminal output. The file is saved as `tx_<txid>.html` in the current directory. | When you want a **visual report** you can share, print, or open in a browser. Includes dark/light theme, collapsible sections, and interactive elements. |
| `--html-output <path>` | Set a custom file path for the HTML report (e.g. `report.html`). | When you want to control where the report is saved, or generate multiple reports without overwriting. |
| `--open` | Automatically open the HTML report in your default browser after generating it. Only works with `--html`. | Convenience — saves you from manually finding and opening the file. Separated from `--html` so automated scripts don't pop up browser windows. |
| `--json` | Output the full decoded transaction as a JSON object. | When you want to **pipe the output** to another tool (e.g. `jq`), store it in a database, or process it programmatically. |
| `--findings` | Show only the findings/issues, not the full transaction decode. | When you want a **quick security/privacy check** without reading through all the raw data. Combine with `--json` for machine-readable output. |
| `--fetch-fee-estimates` | Fetch current mempool fee estimates from the API and compare the transaction's fee rate against them (fastestFee, halfHourFee, hourFee, etc.). | When you want to know **how this TX's fee compares to current network conditions**. Only meaningful for recent/unconfirmed transactions. |
| `--api <url>` | Use a different Esplora-compatible API instead of the default `mempool.space`. | When mempool.space is down, rate-limited, or you want to use a **self-hosted** Esplora instance. Also needed for testnet/signet with the correct URL. |
| `--network <name>` | Set the Bitcoin network: `mainnet` (default), `testnet`, `signet`, or `regtest`. This changes address encoding (version bytes, Bech32 HRP) and explorer links. | When analyzing transactions from **testnet or signet**. Without this, addresses would be derived with mainnet prefixes and look wrong. |
| `--no-explorer-json` | Skip fetching the `/tx/:txid` JSON metadata from the API. Only the raw hex is fetched. | When you want **faster analysis** or don't need prevout values, fees, or block confirmation status. The tool still decodes the full transaction but can't calculate fees or show input addresses. |
| `--strict-txid` | Abort with an error if the locally calculated TXID doesn't match the requested TXID. By default, a mismatch only shows a warning. | For **audit scenarios** where you need to guarantee the API returned the correct data. Protects against API errors or man-in-the-middle attacks. |
| `--update-intel` | Download and create all intelligence files in the `/intel/` folder. Downloads the OFAC SDN sanctions list live. Creates templates for BitcoinAbuse and Chainabuse. | Run this **once after installation** and then periodically (e.g. monthly) to keep the OFAC sanctions list up to date. No TXID needed — this is a maintenance command. |

### Parameter Combinations

Some useful combinations:

```bash
# Quick security check
python btc_raw_tx_inspector.py <txid> --findings

# Machine-readable findings for scripting
python btc_raw_tx_inspector.py <txid> --findings --json

# Full visual report with current fee context
python btc_raw_tx_inspector.py <txid> --html --open --fetch-fee-estimates

# Offline analysis from raw hex
python btc_raw_tx_inspector.py --rawhex 0100000001... --html --html-output offline_report.html

# Testnet transaction
python btc_raw_tx_inspector.py <txid> --network testnet --api https://mempool.space/testnet/api

# Strict audit mode
python btc_raw_tx_inspector.py <txid> --strict-txid --findings --json
```

---

## Example: Analyzing Satoshi's First Transaction

```bash
python btc_raw_tx_inspector.py f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
```

This is the famous first Bitcoin transaction — 10 BTC from Satoshi Nakamoto to Hal Finney (Block 170, January 12, 2009). The inspector shows:

- **P2PK script type** (Satoshi's original format, public key exposed)
- **Fee = 0** with historical explanation
- **Quantum risk HIGH** for P2PK outputs
- **Known addresses**: Satoshi (Genesis Block), Hal Finney
- **Teaching points**: Why P2PK was replaced, why fee=0 was possible

---

## Example: Analyzing the SIGHASH_SINGLE Bug

```bash
python btc_raw_tx_inspector.py 99fc1e5c753459808bac56435b3d45f2fcf0dd73016ea14460d63e9ddf353714 --findings
```

This transaction exploits the SIGHASH_SINGLE bug. The inspector detects:

- **CRITICAL**: 4 inputs with `input_index >= output_count`
- Correct explanation: "The signed hash becomes constant value `0x0000...0001`"
- **Coverage Map** showing exactly which fields are unprotected
- The difference between Legacy (hash-1 bug) and Taproot (consensus failure)

---

## Intel Architecture

```
BitcoinInspector/
├── btc_raw_tx_inspector.py      # Main script
├── README.md
├── .gitignore
└── intel/                        # Intelligence data (created by --update-intel)
    ├── teaching_cases.json       # Historical cases with learning points
    ├── exchange_addresses.json   # Exchange/mining pool/mixer addresses
    ├── ofac_addresses.json       # OFAC sanctioned addresses (auto-downloaded)
    ├── bitcoinabuse_cache.json   # Community abuse reports (template)
    └── chainabuse_cache.json     # Chainabuse reports (template)
```

### Confidence Levels

Every address match includes its confidence level:

| Level | Priority | Meaning | Example |
|-------|----------|---------|---------|
| `official` | 100 | Government/court document | OFAC SDN List, DOJ indictment |
| `public_reported` | 70 | Reputable report, exchange self-disclosure | Chainalysis research, blockchain.info labels |
| `community` | 40 | User reports (not court-proof) | BitcoinAbuse, Chainabuse |
| `heuristic` | 25 | Automated analysis, may be wrong | Cluster analysis |

Higher confidence always takes priority when the same address appears in multiple sources.

### Important Forensic Disclaimers

The tool always shows these warnings with address matches:

```
• Address match ≠ wallet/entity attribution
• Community report ≠ official proof  
• No hit ≠ clean address
```

### Adding Custom Intel

Add entries to any JSON file in `/intel/` or create new ones:

```json
{
    "address": "bc1q...",
    "category": "ransomware",
    "label": "LockBit 3.0",
    "risk": "CRITICAL",
    "description": "Ransom collection address from LockBit campaign",
    "confidence": "public_reported",
    "source": "Chainalysis Research 2024"
}
```

---

## Finding Codes

All findings have stable machine-readable codes for filtering:

### Security

| Code | Severity | What |
|------|----------|------|
| `LEGACY_SIGHASH_SINGLE_BUG` | CRITICAL | SIGHASH_SINGLE with missing output (hash-1 bug) |
| `TAPROOT_SIGHASH_SINGLE_INVALID` | CRITICAL | Taproot SIGHASH_SINGLE consensus failure |
| `ECDSA_NONCE_REUSE` | CRITICAL | Same R-value in multiple signatures → private key recoverable |
| `SIGHASH_NONE_NO_OUTPUTS` | HIGH | No outputs are signed |
| `ANYONECANPAY_SINGLE_INPUT` | INFO-HIGH | Only one input is bound |
| `EMPTY_SCRIPTPUBKEY` | CRITICAL | Anyone can spend these coins |
| `HIGH_S_SIGNATURE` | MEDIUM | BIP-62/BIP-146 malleability |

### Privacy

| Code | Severity | What |
|------|----------|------|
| `ADDRESS_REUSE` | LOW | Same address in inputs and outputs |
| `ROUND_AMOUNT_OUTPUT` | INFO | Round BTC amount reveals payment vs change |
| `CHANGE_OUTPUT_HEURISTIC` | INFO | Change output likely identified |
| `MIXED_INPUT_TYPES` | INFO | Different script types → clustering signal |
| `MIXED_OUTPUT_TYPES` | INFO | Facilitates change detection |

### Wallet

| Code | Severity | What |
|------|----------|------|
| `ANTI_FEE_SNIPING` | INFO | Bitcoin Core / Electrum pattern |
| `SEQUENCE_BITCOIN_CORE_PATTERN` | INFO | 0xFFFFFFFD → Bitcoin Core with RBF |
| `BATCH_TRANSACTION` | INFO | Exchange/payment processor payout |
| `UTXO_CONSOLIDATION` | INFO | Many inputs → 1 output |
| `PURE_LEGACY_TX` | INFO | No SegWit (pre-2017 wallet) |
| `DUST_OUTPUT` | MEDIUM | Below 546 sats dust limit |

### Lightning / Advanced

| Code | Severity | What |
|------|----------|------|
| `LIGHTNING_LIGHTNING_FUNDING` | INFO | 2-of-2 multisig (likely LN channel) |
| `LIGHTNING_HTLC` | INFO | Hash Time-Locked Contract detected |
| `LIGHTNING_LIGHTNING_COMMITMENT` | INFO | LN commitment transaction pattern |
| `QUANTUM_RISK_P2PK` | MEDIUM | Public key exposed (quantum vulnerable) |
| `QUANTUM_SAFE_HASHED` | INFO | Key is hashed (quantum safe while unspent) |

### Address Intelligence

| Code | Severity | What |
|------|----------|------|
| `KNOWN_ADDR_SANCTIONED` | CRITICAL | OFAC sanctioned address |
| `KNOWN_ADDR_SCAM` | HIGH | Known scam address |
| `KNOWN_ADDR_SEIZED` | HIGH | Law enforcement seizure |
| `KNOWN_ADDR_EXCHANGE_HOT` | INFO | Exchange hot wallet |
| `KNOWN_ADDR_HISTORICAL` | INFO | Historically significant address |

---

## Interesting Transactions to Analyze

| TXID | What | Why interesting |
|------|------|-----------------|
| `f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16` | First BTC transaction | P2PK, fee=0, Satoshi → Hal Finney |
| `99fc1e5c753459808bac56435b3d45f2fcf0dd73016ea14460d63e9ddf353714` | SIGHASH_SINGLE bug | 5 inputs, 1 output, signature reuse |
| `a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d` | Pizza transaction | 10,000 BTC for two pizzas (2010) |

---

## API Sources

The tool uses public APIs. No API key required.

| API | Used for | Default |
|-----|----------|---------|
| [mempool.space](https://mempool.space/api) | TX hex, metadata, fees | ✅ Default |
| [Blockstream Esplora](https://blockstream.info/api) | Alternative API | `--api` flag |
| [OFAC SDN](https://www.treasury.gov/ofac/downloads/sdn.csv) | Sanctions list | `--update-intel` |

---

## Limitations

- **Not a full node**: Relies on explorer APIs for prevout data (fees, addresses, block status). Raw TX parsing is fully local.
- **Address database is small**: ~20 built-in + OFAC download. For professional compliance, use Chainalysis/Elliptic.
- **Schnorr detection is heuristic**: Without prevout context, 64/65-byte witness items may be misclassified.
- **No cluster analysis**: Only exact address matches, no wallet clustering.
- **Fee estimates are approximate**: Static thresholds + optional live mempool comparison.

---

## Contributing

1. Fork the repository
2. Add intelligence data to `/intel/` JSON files
3. Add new script type detections or audit checks
4. Submit a pull request

### Adding a new finding check

Add to `audit_scripts()` or `_analyze_wallet_fingerprint()`:

```python
findings.append(Finding(
    severity="MEDIUM",       # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category="script",       # script, sighash, fee, privacy, wallet, quantum, lightning
    location="output[0]",    # where in the TX
    message="Short description",
    detail="Detailed explanation with WHY and WHAT CAN HAPPEN",
    code="YOUR_CHECK_CODE",  # stable, machine-readable
))
```

---

## License

MIT License. See [LICENSE](LICENSE) for details.

---

## Disclaimer

This tool is for **educational and analytical purposes only**. It is not financial advice, legal advice, or a compliance tool. For professional AML/KYC compliance, use regulated commercial services.

Address attribution from the built-in database is based on public sources and may be incomplete or outdated. **An address match does not prove identity.** **No match does not mean the address is clean.**
