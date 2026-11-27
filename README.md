<div align="center">

<!-- Header banner matching profile theme -->
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:3d0000,100:e5383b&height=210&section=header&text=btc-triage&fontColor=ffffff&fontSize=56&fontAlignY=35&desc=Bitcoin%20TX%20%C2%B7%20Address%20%C2%B7%20Mempool%20Diagnostics&descAlignY=57&animation=fadeIn" width="100%" alt="btc-triage" />

<!-- Animated typing subtitle -->
<a href="https://btc-triage.vercel.app">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=19&pause=1000&color=E5383B&center=true&vCenter=true&width=680&lines=Zero-Dependency+Bitcoin+Protocol+Diagnostics;Base58Check+%C2%B7+Bech32+(BIP-173)+%C2%B7+Taproot+(BIP-350);Raw+SegWit+%26+Legacy+TX+Hex+Decoder;Live+Esplora+Stuck-TX+Triage+(RBF+%26+CPFP)" alt="btc-triage capabilities" />
</a>

<br />

<!-- Live status & telemetry badges -->
<p align="center">
  <a href="https://btc-triage.vercel.app"><img src="https://img.shields.io/badge/Live_Web_App-btc--triage.vercel.app-e5383b?style=for-the-badge&logo=vercel&logoColor=white" alt="Live Demo on Vercel" /></a>
  <a href="https://github.com/baerozgaarmard/btc-triage/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/baerozgaarmard/btc-triage/ci.yml?branch=main&label=CI&style=for-the-badge&logo=githubactions&logoColor=white" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-1f2937?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Runtime_Deps-Zero_(Stdlib)-1f2937?style=for-the-badge" alt="Zero Dependencies" />
</p>

<h5><i>⚡ Pure Python standard library primitives, deterministic protocol math, zero third-party SDK bloat. ⚡</i></h5>

</div>

---

<!-- Right-aligned Protocol Matrix + Console intro -->
<table align="right">
  <tr><th colspan="2" align="left">🧭 Protocol Coverage</th></tr>
  <tr><td>Base58Check (P2PKH / P2SH)</td><td><code>Offline</code></td></tr>
  <tr><td>Bech32 / Bech32m (SegWit / Taproot)</td><td><code>BIP-173/350</code></td></tr>
  <tr><td>Raw TX Decoder (Weight / vSize / Dust)</td><td><code>Byte-Level</code></td></tr>
  <tr><td>RBF &amp; Unconfirmed Parent Triage</td><td><code>BIP-125</code></td></tr>
  <tr><td>Esplora Mainnet &amp; Testnet API</td><td><code>Live REST</code></td></tr>
</table>

### ₿ Overview

**`btc-triage` (`satcheck`)** is a zero-dependency Bitcoin address validator, byte-level raw transaction decoder, and live mempool stuck-transaction triage tool — packaged as both a **Python CLI** and a **Vercel Serverless web workbench** ([btc-triage.vercel.app](https://btc-triage.vercel.app)).

```console
$ python satcheck.py fees
Mempool (mainnet): fastest=1.07 | 30m=1.07 | 1h=0.98 | min=0.1 sat/vB

$ python satcheck.py tx b413ea32ed2d2fb6ea4b821fc37ebf3ea7a0d68b78b6830ab0aadb5852489519
Status    : UNCONFIRMED [mainnet] · RBF: YES · SegWit: YES
Diagnosis : Blocked by 1 unconfirmed parent tx(s); cannot confirm alone.
Action    : RBF (BIP-125) eligible: bump fee to >= 2 sat/vB (+224 sats minimum).
```

<br clear="both" />

---

### 🛠 Tech Stack

<div align="center">
  <img src="https://skillicons.dev/icons?i=python,html,css,js,vercel,githubactions,git&perline=7" alt="Tech Stack" />
</div>

---

### 📸 Live Web Workbench Screenshots

<table>
  <tr>
    <td colspan="2" align="center">
      <a href="https://btc-triage.vercel.app"><img src="assets/ui-tx-triage.png" width="100%" alt="btc-triage live mempool transaction triage view" /></a>
      <br />
      <b><a href="https://btc-triage.vercel.app">Live TXID Triage &amp; Mempool Fee Tape</a></b>
      <br />
      <sub>Live Esplora fee targets, 5-column transaction ledger, RBF/parent diagnostics, and per-output script/dust table</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="assets/ui-addr-check.png" width="100%" alt="Offline Taproot Bech32m address verification" />
      <br />
      <b>Offline Address Check (Bech32m / Base58Check)</b>
      <br />
      <sub>Validates double-SHA256 &amp; polymod checksums, witness version, and decoded program hex</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="assets/ui-raw-tx.png" width="100%" alt="Raw Bitcoin transaction hex decoder" />
      <br />
      <b>Byte-Level Raw TX Hex Decoder</b>
      <br />
      <sub>Computes txid, wtxid, SegWit weight/vSize, BIP-125 RBF signaling, and output dust checks</sub>
    </td>
  </tr>
</table>

---

### 🚀 Quickstart & Usage

<!-- Collapsible drawers matching profile README -->
<details>
  <summary><b>⌨️ CLI Commands</b> <i>(click to expand)</i></summary>
  <br />

```bash
# 1. Validate Base58Check (1.../3...) or Bech32/Bech32m (bc1q.../bc1p...) offline
python satcheck.py addr bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0

# 2. Decode raw transaction hex offline (txid, wtxid, weight, vsize, RBF, dust)
python satcheck.py --json raw <tx_hex>

# 3. Live mempool recommended fee rates (sat/vB)
python satcheck.py fees

# 4. Diagnose a live transaction on mainnet or testnet
python satcheck.py tx <txid>
python satcheck.py tx <txid> --testnet
python satcheck.py tx <txid> --api-url https://mempool.space/api
```

</details>

<details>
  <summary><b>🌐 Serverless API &amp; Architecture</b> <i>(click to expand)</i></summary>
  <br />

| File | Role |
| :--- | :--- |
| [satcheck.py](satcheck.py) | Pure-stdlib Bitcoin crypto (`Base58Check`, `BIP-173`, `BIP-350`), raw tx decoder, and Esplora triage engine |
| [api/triage.py](api/triage.py) | Vercel Python `BaseHTTPRequestHandler` exposing `GET/POST /api/triage` (`fees`, `addr`, `raw`, `tx`, `recent`) |
| [public/index.html](public/index.html) | Zero-build static frontend served at `/` |
| [test_satcheck.py](test_satcheck.py) | `pytest` suite covering official BIP-173/350/Base58Check vectors, SegWit/legacy raw txs, and API routing |

```bash
# Query the live API directly
curl "https://btc-triage.vercel.app/api/triage?mode=fees"
curl "https://btc-triage.vercel.app/api/triage?mode=addr&q=bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
```

</details>

<details>
  <summary><b>🧪 Run Tests Locally</b> <i>(click to expand)</i></summary>
  <br />

```bash
python -m pytest -v
```

- Covers Base58Check valid/corrupt checksums, BIP-173/BIP-350 vectors & mixed-case/wrong-constant failures, real mainnet SegWit weight/vSize calculation, legacy dust detection, unconfirmed-parent + BIP-125 RBF triage, CLI exit codes, and `/api/triage` dispatch (`7/7` passing).

</details>

---

### 🤝 Author

Built by **Ayush Bhatt** (`@baerozgaarmard`) · [Live Demo](https://btc-triage.vercel.app) · [GitHub Profile](https://github.com/baerozgaarmard) · [LinkedIn](https://www.linkedin.com/in/ayushbhatt207)

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:e5383b,100:3d0000&height=110&section=footer" width="100%" alt="" />

</div>
