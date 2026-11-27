# btc-triage (`satcheck`)

**Live Web Demo:** https://btc-triage.vercel.app

Zero-dependency Bitcoin address validator, raw transaction decoder, and live mempool stuck-transaction triage tool.

Built with pure Python standard library primitives (`hashlib`, `io`, `urllib.request`, `json`, `argparse`) — no third-party crypto SDK wrappers and no AI/LLM fluff.

## What it does

- **`addr <address>`** — Offline cryptographic verification for:
  - **Base58Check** (`P2PKH`, `P2SH`, mainnet/testnet, double-SHA256 checksum)
  - **Bech32 (BIP-173)** and **Bech32m (BIP-350)** (`P2WPKH` v0, `P2WSH` v0, `P2TR` Taproot v1) with strict polymod, witness-version constant, and mixed-case validation
- **`raw <hex>`** — Byte-level Bitcoin transaction parser:
  - Computes exact `txid`, `wtxid`, `base_bytes`, `total_bytes`, `weight`, and `vsize`
  - Classifies `scriptPubKey` outputs (`P2PKH`, `P2SH`, `P2WPKH`, `P2WSH`, `P2TR`, `OP_RETURN`)
  - Detects **BIP-125 RBF** signaling (`nSequence < 0xfffffffe`) and dust outputs
- **`tx <txid>`** — Live Esplora (`blockstream.info/api` with `mempool.space/api` fallback) triage:
  - Cross-checks live metadata against our raw hex decoder
  - Compares effective `sat/vB` against current block targets
  - Checks for unconfirmed parent transactions blocking confirmation
  - Calculates minimum extra sats for an **RBF** bump (BIP-125 Rule 4) and **CPFP** viability
- **`fees`** — Fetches live mempool fee targets (`fastestFee`, `halfHourFee`, `hourFee`, `minimumFee`)

## Quickstart

```bash
# Run directly with Python 3.11+ (0 dependencies)
python satcheck.py addr bc1q87hc303x4jxkwzu534vem7fcr4fkasgr38c7rw
python satcheck.py fees
python satcheck.py tx b413ea32ed2d2fb6ea4b821fc37ebf3ea7a0d68b78b6830ab0aadb5852489519
python satcheck.py --json raw <tx_hex>
```

## Web UI & Vercel Serverless API

Includes a zero-build static web UI ([public/index.html](public/index.html)) backed by a Python `BaseHTTPRequestHandler` serverless function ([api/triage.py](api/triage.py)) exposing `GET/POST /api/triage` (`mode=fees|addr|raw|tx|recent`).

## Run tests

```bash
python -m pytest -v
```
