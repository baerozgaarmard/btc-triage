"""Zero-dependency Bitcoin address, raw transaction, and mempool stuck-tx triage tool."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import io
import json
import math
import sys
import urllib.error
import urllib.request

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_INDEX = {c: i for i, c in enumerate(_BECH32_CHARSET)}
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

_B58_VERSIONS = {
    0x00: ("mainnet", "P2PKH"),
    0x05: ("mainnet", "P2SH"),
    0x6F: ("testnet", "P2PKH"),
    0xC4: ("testnet", "P2SH"),
}

_BECH32_HRPS = {"bc": "mainnet", "tb": "testnet", "bcrt": "regtest"}

# Conservative dust limits by output type (satoshis)
_DUST_LIMITS = {
    "P2PKH": 546,
    "P2SH": 540,
    "P2WPKH": 294,
    "P2WSH": 330,
    "P2TR": 330,
}


def _dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: list[int], frombits: int, tobits: int, pad: bool) -> list[int] | None:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


@dataclass
class AddressInfo:
    address: str
    valid: bool
    network: str | None = None
    script_type: str | None = None
    encoding: str | None = None
    witness_version: int | None = None
    program_hex: str | None = None
    error: str | None = None


def decode_address(addr: str) -> AddressInfo:
    """Decode and checksum-verify Base58Check or BIP-173/350 SegWit/Taproot addresses."""
    s = addr.strip()
    if not s:
        return AddressInfo(address=addr, valid=False, error="Empty address")

    # Try Bech32 / Bech32m first when matching HRP prefix
    lower = s.lower()
    if any(lower.startswith(hrp + "1") for hrp in _BECH32_HRPS):
        if s != lower and s != s.upper():
            return AddressInfo(address=addr, valid=False, error="Mixed-case Bech32 address")
        if len(lower) > 90:
            return AddressInfo(address=addr, valid=False, error="Exceeds 90-char BIP-173 limit")
        pos = lower.rfind("1")
        hrp, data_part = lower[:pos], lower[pos + 1 :]
        if hrp not in _BECH32_HRPS or len(data_part) < 7:
            return AddressInfo(address=addr, valid=False, error="Invalid HRP or length")
        if any(c not in _BECH32_INDEX for c in data_part):
            return AddressInfo(address=addr, valid=False, error="Invalid Bech32 character")

        values = [_BECH32_INDEX[c] for c in data_part]
        const = _bech32_polymod(_bech32_hrp_expand(hrp) + values)
        if const == _BECH32_CONST:
            enc = "Bech32 (BIP-173)"
        elif const == _BECH32M_CONST:
            enc = "Bech32m (BIP-350)"
        else:
            return AddressInfo(address=addr, valid=False, error="Checksum mismatch")

        witver = values[0]
        if witver > 16:
            return AddressInfo(address=addr, valid=False, error="Invalid witness version")
        if witver == 0 and const != _BECH32_CONST:
            return AddressInfo(address=addr, valid=False, error="Witness v0 must use Bech32")
        if witver != 0 and const != _BECH32M_CONST:
            return AddressInfo(address=addr, valid=False, error="Witness v1+ must use Bech32m")

        prog_bytes = _convertbits(values[1:-6], 5, 8, False)
        if prog_bytes is None or not (2 <= len(prog_bytes) <= 40):
            return AddressInfo(address=addr, valid=False, error="Invalid witness program")
        if witver == 0 and len(prog_bytes) not in (20, 32):
            return AddressInfo(address=addr, valid=False, error="Invalid v0 program length")
        if witver == 1 and len(prog_bytes) != 32:
            return AddressInfo(address=addr, valid=False, error="Invalid v1 Taproot length")

        if witver == 0:
            stype = "P2WPKH" if len(prog_bytes) == 20 else "P2WSH"
        elif witver == 1:
            stype = "P2TR (Taproot)"
        else:
            stype = f"Witness v{witver}"

        return AddressInfo(
            address=s,
            valid=True,
            network=_BECH32_HRPS[hrp],
            script_type=stype,
            encoding=enc,
            witness_version=witver,
            program_hex=bytes(prog_bytes).hex(),
        )

    # Base58Check fallback
    if any(c not in _B58_INDEX for c in s):
        return AddressInfo(address=addr, valid=False, error="Unknown format or invalid Base58 char")

    num = 0
    for c in s:
        num = num * 58 + _B58_INDEX[c]
    leading_zeros = len(s) - len(s.lstrip("1"))
    raw = b"\x00" * leading_zeros + (num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b"")
    if len(raw) != 25:
        return AddressInfo(address=addr, valid=False, error=f"Expected 25 decoded bytes, got {len(raw)}")

    payload, checksum = raw[:-4], raw[-4:]
    if _dsha256(payload)[:4] != checksum:
        return AddressInfo(address=addr, valid=False, error="Base58Check checksum mismatch")

    ver = payload[0]
    if ver not in _B58_VERSIONS:
        return AddressInfo(address=addr, valid=False, error=f"Unsupported Base58 version 0x{ver:02x}")
    network, stype = _B58_VERSIONS[ver]
    return AddressInfo(
        address=s,
        valid=True,
        network=network,
        script_type=stype,
        encoding="Base58Check",
        program_hex=payload[1:].hex(),
    )


def _read_exact(buf: io.BytesIO, n: int) -> bytes:
    chunk = buf.read(n)
    if len(chunk) != n:
        raise ValueError(f"Unexpected EOF: needed {n} bytes, got {len(chunk)}")
    return chunk


def _read_varint(buf: io.BytesIO) -> tuple[int, bytes]:
    first = _read_exact(buf, 1)
    b = first[0]
    if b < 0xFD:
        return b, first
    sizes = {0xFD: 2, 0xFE: 4, 0xFF: 8}
    extra = _read_exact(buf, sizes[b])
    return int.from_bytes(extra, "little"), first + extra


def classify_script_pubkey(script: bytes) -> str:
    """Classify standard Bitcoin scriptPubKey byte patterns."""
    n = len(script)
    if n == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return "P2PKH"
    if n == 23 and script[:2] == b"\xa9\x14" and script[22:] == b"\x87":
        return "P2SH"
    if n == 22 and script[:2] == b"\x00\x14":
        return "P2WPKH"
    if n == 34 and script[:2] == b"\x00\x20":
        return "P2WSH"
    if n == 34 and script[:2] == b"\x51\x20":
        return "P2TR"
    if n >= 1 and script[0] == 0x6A:
        return "OP_RETURN"
    return "unknown"


@dataclass
class TxInput:
    prev_txid: str
    vout: int
    script_sig_len: int
    sequence: int
    rbf_signaled: bool
    witness_items: int = 0


@dataclass
class TxOutput:
    index: int
    value_sats: int
    script_type: str
    is_dust: bool
    script_hex: str


@dataclass
class DecodedTx:
    txid: str
    wtxid: str
    version: int
    segwit: bool
    locktime: int
    base_bytes: int
    total_bytes: int
    weight: int
    vsize: int
    rbf_signaled: bool
    total_output_sats: int
    inputs: list[TxInput]
    outputs: list[TxOutput]


def decode_raw_tx(hex_str: str) -> DecodedTx:
    """Parse raw Bitcoin transaction hex and compute exact txid, weight, vsize, and RBF flags."""
    cleaned = "".join(hex_str.split())
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("Invalid hex string") from exc
    if len(raw) < 10:
        raise ValueError("Transaction too short")

    buf = io.BytesIO(raw)
    legacy_parts: list[bytes] = []

    ver_bytes = _read_exact(buf, 4)
    legacy_parts.append(ver_bytes)
    version = int.from_bytes(ver_bytes, "little", signed=True)

    peek = _read_exact(buf, 2)
    segwit = peek == b"\x00\x01"
    if not segwit:
        buf.seek(-2, io.SEEK_CUR)

    vin_count, vin_var_bytes = _read_varint(buf)
    legacy_parts.append(vin_var_bytes)

    inputs: list[TxInput] = []
    for _ in range(vin_count):
        prev_hash = _read_exact(buf, 32)
        vout_bytes = _read_exact(buf, 4)
        ssig_len, ssig_var_bytes = _read_varint(buf)
        ssig = _read_exact(buf, ssig_len)
        seq_bytes = _read_exact(buf, 4)
        legacy_parts.extend((prev_hash, vout_bytes, ssig_var_bytes, ssig, seq_bytes))

        seq = int.from_bytes(seq_bytes, "little")
        inputs.append(
            TxInput(
                prev_txid=prev_hash[::-1].hex(),
                vout=int.from_bytes(vout_bytes, "little"),
                script_sig_len=ssig_len,
                sequence=seq,
                rbf_signaled=seq < 0xFFFFFFFE,
            )
        )

    vout_count, vout_var_bytes = _read_varint(buf)
    legacy_parts.append(vout_var_bytes)

    outputs: list[TxOutput] = []
    for idx in range(vout_count):
        val_bytes = _read_exact(buf, 8)
        spk_len, spk_var_bytes = _read_varint(buf)
        spk = _read_exact(buf, spk_len)
        legacy_parts.extend((val_bytes, spk_var_bytes, spk))

        sats = int.from_bytes(val_bytes, "little")
        stype = classify_script_pubkey(spk)
        dust_floor = _DUST_LIMITS.get(stype)
        outputs.append(
            TxOutput(
                index=idx,
                value_sats=sats,
                script_type=stype,
                is_dust=dust_floor is not None and sats < dust_floor,
                script_hex=spk.hex(),
            )
        )

    if segwit:
        for inp in inputs:
            item_count, _ = _read_varint(buf)
            inp.witness_items = item_count
            for _ in range(item_count):
                item_len, _ = _read_varint(buf)
                _read_exact(buf, item_len)

    lock_bytes = _read_exact(buf, 4)
    legacy_parts.append(lock_bytes)
    if buf.tell() != len(raw):
        raise ValueError(f"Trailing {len(raw) - buf.tell()} unparsed bytes")

    legacy_bytes = b"".join(legacy_parts)
    base_bytes = len(legacy_bytes)
    total_bytes = len(raw)
    weight = base_bytes * 3 + total_bytes
    vsize = math.ceil(weight / 4)

    return DecodedTx(
        txid=_dsha256(legacy_bytes)[::-1].hex(),
        wtxid=_dsha256(raw)[::-1].hex(),
        version=version,
        segwit=segwit,
        locktime=int.from_bytes(lock_bytes, "little"),
        base_bytes=base_bytes,
        total_bytes=total_bytes,
        weight=weight,
        vsize=vsize,
        rbf_signaled=any(i.rbf_signaled for i in inputs),
        total_output_sats=sum(o.value_sats for o in outputs),
        inputs=inputs,
        outputs=outputs,
    )


_DEFAULT_APIS = {
    "mainnet": ("https://blockstream.info/api", "https://mempool.space/api"),
    "testnet": ("https://blockstream.info/testnet/api", "https://mempool.space/testnet/api"),
}


def _fetch(url: str, as_json: bool = True):
    req = urllib.request.Request(url, headers={"User-Agent": "btc-triage/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            text = resp.read().decode("utf-8")
            return json.loads(text) if as_json else text
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} fetching {url}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error fetching {url}: {exc.reason}") from exc


def _fetch_esplora(path: str, network: str, api_url: str | None = None, as_json: bool = True):
    bases = (api_url.rstrip("/"),) if api_url else _DEFAULT_APIS[network]
    last_err: Exception | None = None
    for base in bases:
        try:
            return _fetch(f"{base}{path}", as_json=as_json)
        except RuntimeError as exc:
            last_err = exc
    raise RuntimeError(f"All Esplora backends failed for {path}: {last_err}")


def fetch_recommended_fees(network: str = "mainnet", api_url: str | None = None) -> dict[str, float]:
    """Normalize Esplora /fee-estimates or Mempool /v1/fees/recommended into sat/vB targets."""
    bases = (api_url.rstrip("/"),) if api_url else _DEFAULT_APIS[network]
    last_err: Exception | None = None
    for base in bases:
        try:
            if "mempool.space" in base:
                raw = _fetch(f"{base}/v1/fees/recommended", as_json=True)
                return {
                    "fastestFee": round(float(raw["fastestFee"]), 2),
                    "halfHourFee": round(float(raw["halfHourFee"]), 2),
                    "hourFee": round(float(raw["hourFee"]), 2),
                    "minimumFee": round(float(raw["minimumFee"]), 2),
                }
            est = _fetch(f"{base}/fee-estimates", as_json=True)
            by_blocks = {int(k): float(v) for k, v in est.items()}
            pick = lambda target: by_blocks[min(by_blocks, key=lambda b: (abs(b - target), b))]
            return {
                "fastestFee": round(pick(1), 2),
                "halfHourFee": round(pick(3), 2),
                "hourFee": round(pick(6), 2),
                "minimumFee": round(min(by_blocks.values()), 2),
            }
        except (RuntimeError, KeyError, ValueError) as exc:
            last_err = exc
    raise RuntimeError(f"Failed to fetch fee estimates: {last_err}")


def diagnose_tx(txid: str, network: str = "mainnet", api_url: str | None = None) -> dict:
    """Fetch live Esplora data + raw hex, cross-check decoding, and build triage verdict."""
    clean_id = txid.strip().lower()
    if len(clean_id) != 64 or any(c not in "0123456789abcdef" for c in clean_id):
        raise ValueError("txid must be a 64-char hex string")

    meta = _fetch_esplora(f"/tx/{clean_id}", network, api_url, as_json=True)
    raw_hex = _fetch_esplora(f"/tx/{clean_id}/hex", network, api_url, as_json=False)
    fees = fetch_recommended_fees(network, api_url)

    decoded = decode_raw_tx(raw_hex)
    fee_sats = int(meta["fee"])
    fee_rate = round(fee_sats / decoded.vsize, 2)
    confirmed = bool(meta["status"]["confirmed"])
    block_height = meta["status"].get("block_height")

    # Check whether any input spends an unconfirmed parent tx (common CPFP/stuck-chain blocker)
    # ponytail: sequential parent status lookups; switch to ThreadPoolExecutor if inspecting high-fan-in txs
    unconfirmed_parents: list[str] = []
    if not confirmed:
        seen_parents: set[str] = set()
        for vin in meta.get("vin", []):
            pid = vin.get("txid")
            if pid and not vin.get("is_coinbase") and pid not in seen_parents:
                seen_parents.add(pid)
                pstatus = _fetch_esplora(f"/tx/{pid}/status", network, api_url, as_json=True)
                if not pstatus.get("confirmed"):
                    unconfirmed_parents.append(pid)

    findings: list[str] = []
    actions: list[str] = []

    if confirmed:
        findings.append(f"Confirmed in block {block_height} at {fee_rate} sat/vB.")
    else:
        min_fee = fees["minimumFee"]
        hour_fee = fees["hourFee"]
        half_fee = fees["halfHourFee"]
        fast_fee = fees["fastestFee"]

        if fee_rate < min_fee:
            findings.append(f"Below mempool purge floor ({fee_rate} < {min_fee} sat/vB); at risk of eviction.")
        elif fee_rate < hour_fee:
            findings.append(f"Underpaying for ~1h inclusion ({fee_rate} vs {hour_fee} sat/vB recommended).")
        elif fee_rate < fast_fee:
            findings.append(f"In mempool queue ({fee_rate} sat/vB; next-block target is {fast_fee} sat/vB).")
        else:
            findings.append(f"Fee rate ({fee_rate} sat/vB) already meets next-block target ({fast_fee} sat/vB).")

        if unconfirmed_parents:
            findings.append(f"Blocked by {len(unconfirmed_parents)} unconfirmed parent tx(s); cannot confirm alone.")

        if fee_rate < half_fee:
            # BIP-125 Rule 4 requires replacement fee >= original + min incremental relay (1 sat/vB * vsize)
            target_rate = max(half_fee, math.ceil(fee_rate) + 1)
            extra_sats = max(decoded.vsize, math.ceil(target_rate * decoded.vsize) - fee_sats)
            if decoded.rbf_signaled:
                actions.append(
                    f"RBF (BIP-125) eligible: bump fee to >= {target_rate} sat/vB (+{extra_sats} sats minimum)."
                )
            else:
                actions.append("RBF is NOT signaled (all nSequence >= 0xfffffffe); sender cannot replace.")

            spendable_outputs = [o for o in decoded.outputs if o.script_type != "OP_RETURN" and not o.is_dust]
            if spendable_outputs:
                actions.append(
                    "CPFP possible: spend an owned non-dust output with enough fee to cover both parent+child vbytes."
                )

    dust_outs = [o.index for o in decoded.outputs if o.is_dust]
    if dust_outs:
        findings.append(f"Contains dust output(s) at vout {dust_outs}.")
    if not decoded.segwit:
        findings.append("Non-SegWit serialization (higher vbytes than SegWit/Taproot).")

    return {
        "network": network,
        "txid": decoded.txid,
        "confirmed": confirmed,
        "block_height": block_height,
        "vsize": decoded.vsize,
        "weight": decoded.weight,
        "fee_sats": fee_sats,
        "fee_rate_sat_vb": fee_rate,
        "rbf_signaled": decoded.rbf_signaled,
        "segwit": decoded.segwit,
        "input_count": len(decoded.inputs),
        "outputs": [asdict(o) for o in decoded.outputs],
        "unconfirmed_parents": unconfirmed_parents,
        "recommended_fees_sat_vb": fees,
        "findings": findings,
        "recommended_actions": actions,
    }


def _print_output(data: object, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2))
        return
    if isinstance(data, AddressInfo):
        if not data.valid:
            print(f"INVALID address: {data.error}")
            return
        print(f"Address : {data.address}")
        print(f"Status  : VALID ({data.network})")
        print(f"Type    : {data.script_type} via {data.encoding}")
        if data.witness_version is not None:
            print(f"Witness : v{data.witness_version}")
        print(f"Program : {data.program_hex}")
    elif isinstance(data, DecodedTx):
        print(f"txid    : {data.txid}")
        print(f"wtxid   : {data.wtxid}")
        print(f"Size    : {data.total_bytes} B raw | {data.weight} WU | {data.vsize} vB (segwit={data.segwit})")
        print(f"RBF     : {'YES (BIP-125 signaled)' if data.rbf_signaled else 'NO'}")
        print(f"Inputs  : {len(data.inputs)} | Outputs: {len(data.outputs)} ({data.total_output_sats:,} sats)")
        for o in data.outputs:
            dust_tag = " [DUST]" if o.is_dust else ""
            print(f"  vout[{o.index}] {o.value_sats:>12,} sats  {o.script_type}{dust_tag}")
    elif isinstance(data, dict) and "fee_rate_sat_vb" in data:
        status = f"CONFIRMED (block {data['block_height']})" if data["confirmed"] else "UNCONFIRMED"
        print(f"txid      : {data['txid']}")
        print(f"Status    : {status} [{data['network']}]")
        print(f"Fee       : {data['fee_sats']:,} sats / {data['vsize']} vB = {data['fee_rate_sat_vb']} sat/vB")
        print(f"RBF       : {'YES' if data['rbf_signaled'] else 'NO'} | SegWit: {'YES' if data['segwit'] else 'NO'}")
        f = data["recommended_fees_sat_vb"]
        print(f"Mempool   : fast={f['fastestFee']} | 30m={f['halfHourFee']} | 1h={f['hourFee']} | min={f['minimumFee']} sat/vB")
        for line in data["findings"]:
            print(f"Diagnosis : {line}")
        for act in data["recommended_actions"]:
            print(f"Action    : {act}")
    elif isinstance(data, dict):
        print(
            f"Mempool ({data['network']}): fastest={data['fastestFee']} | 30m={data['halfHourFee']} "
            f"| 1h={data['hourFee']} | min={data['minimumFee']} sat/vB"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="satcheck", description="Bitcoin address, raw tx, and mempool triage CLI")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_addr = sub.add_parser("addr", help="Validate and classify a Bitcoin address")
    p_addr.add_argument("address")

    p_raw = sub.add_parser("raw", help="Decode raw Bitcoin transaction hex")
    p_raw.add_argument("hex")

    p_tx = sub.add_parser("tx", help="Triage a live transaction via Esplora/Mempool API")
    p_tx.add_argument("txid")
    p_tx.add_argument("--testnet", action="store_true")
    p_tx.add_argument("--api-url", help="Custom Esplora/Mempool API base URL")

    p_fees = sub.add_parser("fees", help="Fetch live recommended fee rates")
    p_fees.add_argument("--testnet", action="store_true")
    p_fees.add_argument("--api-url", help="Custom Esplora/Mempool API base URL")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "addr":
            res = decode_address(args.address)
            _print_output(asdict(res) if args.json else res, args.json)
            return 0 if res.valid else 2
        if args.cmd == "raw":
            res = decode_raw_tx(args.hex)
            _print_output(asdict(res) if args.json else res, args.json)
            return 0
        if args.cmd == "tx":
            res = diagnose_tx(args.txid, network="testnet" if args.testnet else "mainnet", api_url=args.api_url)
            _print_output(res, args.json)
            return 0
        if args.cmd == "fees":
            net = "testnet" if args.testnet else "mainnet"
            res = fetch_recommended_fees(network=net, api_url=args.api_url)
            res["network"] = net
            _print_output(res, args.json)
            return 0
    except (ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
