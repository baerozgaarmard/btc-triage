"""Tests for satcheck Bitcoin address, raw transaction, and triage diagnostics."""

import pytest

import satcheck

# Real SegWit mainnet tx fetched from blockstream.info (1 input, 2 outputs: OP_RETURN + P2WPKH)
SAMPLE_SEGWIT_HEX = (
    "02000000000101b77d9b6c913623419541ca9a093d16a849fba79440d7e9abf5181ef20bc068e4"
    "0100000000fdffffff020000000000000000076a5d04140114007dfd0000000000001600143faf88"
    "be26ac8d670b948d599df9381d536ec1030247304402201bddfcff3f6342f71614b0ca9b97ec4336"
    "eb64862b7af06571309e8ae7261bb502205615ebeac798e10d60802d028649c48ffb593564ef87e2"
    "51ba6ac5f55061546b012103cd20670b0ca30a7591205e23c4490b731399425b30eac3053bc05a8d"
    "5a1cb6df00000000"
)
SAMPLE_SEGWIT_TXID = "b413ea32ed2d2fb6ea4b821fc37ebf3ea7a0d68b78b6830ab0aadb5852489519"


def test_decode_base58_addresses():
    p2pkh = satcheck.decode_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    assert p2pkh.valid is True
    assert p2pkh.network == "mainnet"
    assert p2pkh.script_type == "P2PKH"

    p2sh = satcheck.decode_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
    assert p2sh.valid is True
    assert p2sh.script_type == "P2SH"

    bad = satcheck.decode_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")
    assert bad.valid is False
    assert "checksum" in (bad.error or "").lower()


def test_decode_bech32_and_bech32m_vectors():
    # Official BIP-173 P2WPKH v0 vector
    v0 = satcheck.decode_address("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4")
    assert v0.valid is True
    assert v0.network == "mainnet"
    assert v0.script_type == "P2WPKH"
    assert v0.witness_version == 0
    assert v0.program_hex == "751e76e8199196d454941c45d1b3a323f1433bd6"

    # Real mainnet P2WPKH from sample tx
    v0_real = satcheck.decode_address("bc1q87hc303x4jxkwzu534vem7fcr4fkasgr38c7rw")
    assert v0_real.valid is True
    assert v0_real.program_hex == "3faf88be26ac8d670b948d599df9381d536ec103"

    # Official BIP-350 Taproot v1 vector (Bech32m)
    taproot = satcheck.decode_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
    assert taproot.valid is True
    assert taproot.script_type == "P2TR (Taproot)"
    assert taproot.encoding == "Bech32m (BIP-350)"
    assert taproot.witness_version == 1

    # Mixed case must fail per BIP-173
    mixed = satcheck.decode_address("bc1qW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4")
    assert mixed.valid is False

    # Witness v1 encoded with legacy Bech32 instead of Bech32m must fail
    wrong_const = satcheck.decode_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd")
    assert wrong_const.valid is False


def test_decode_raw_segwit_tx():
    tx = satcheck.decode_raw_tx(SAMPLE_SEGWIT_HEX)
    assert tx.txid == SAMPLE_SEGWIT_TXID
    assert tx.segwit is True
    assert tx.total_bytes == 207
    assert tx.weight == 501
    assert tx.vsize == 126
    assert tx.rbf_signaled is True
    assert tx.inputs[0].sequence == 0xFFFFFFFD
    assert tx.outputs[0].script_type == "OP_RETURN"
    assert tx.outputs[1].script_type == "P2WPKH"
    assert tx.outputs[1].value_sats == 64893
    assert tx.outputs[1].is_dust is False


def test_decode_raw_legacy_tx_and_dust_detection():
    # Minimal 1-in, 1-out legacy P2PKH tx with non-RBF sequence (0xffffffff) and 400-sat dust output
    legacy_hex = (
        "01000000"
        "01"
        + "11" * 32
        + "00000000"
        + "00"
        + "ffffffff"
        + "01"
        + (400).to_bytes(8, "little").hex()
        + "19"
        + "76a914"
        + "22" * 20
        + "88ac"
        + "00000000"
    )
    tx = satcheck.decode_raw_tx(legacy_hex)
    assert tx.segwit is False
    assert tx.rbf_signaled is False
    assert tx.base_bytes == tx.total_bytes
    assert tx.vsize == tx.total_bytes
    assert tx.outputs[0].script_type == "P2PKH"
    assert tx.outputs[0].is_dust is True


def test_diagnose_tx_underpaying_and_unconfirmed_parent(monkeypatch):
    def fake_esplora(path, network, api_url=None, as_json=True):
        if path == f"/tx/{SAMPLE_SEGWIT_TXID}":
            return {
                "fee": 126,
                "status": {"confirmed": False},
                "vin": [{"txid": "ab" * 32, "is_coinbase": False}],
            }
        if path == f"/tx/{SAMPLE_SEGWIT_TXID}/hex":
            return SAMPLE_SEGWIT_HEX
        if path == f"/tx/{'ab' * 32}/status":
            return {"confirmed": False}
        raise AssertionError(f"Unexpected path {path}")

    monkeypatch.setattr(satcheck, "_fetch_esplora", fake_esplora)
    monkeypatch.setattr(
        satcheck,
        "fetch_recommended_fees",
        lambda network="mainnet", api_url=None: {
            "fastestFee": 12.0,
            "halfHourFee": 8.0,
            "hourFee": 5.0,
            "minimumFee": 2.0,
        },
    )

    verdict = satcheck.diagnose_tx(SAMPLE_SEGWIT_TXID)
    assert verdict["confirmed"] is False
    assert verdict["fee_rate_sat_vb"] == 1.0
    assert verdict["input_count"] == 1
    assert len(verdict["outputs"]) == 2
    assert verdict["unconfirmed_parents"] == ["ab" * 32]
    assert any("purge floor" in f.lower() for f in verdict["findings"])
    assert any("unconfirmed parent" in f.lower() for f in verdict["findings"])
    assert any("RBF (BIP-125) eligible" in a for a in verdict["recommended_actions"])


def test_cli_invalid_address_exits_nonzero(capsys):
    rc = satcheck.main(["addr", "not-a-btc-address"])
    assert rc == 2
    assert "INVALID" in capsys.readouterr().out


def test_api_handler_dispatch():
    from api.triage import handle_query

    status, data = handle_query("addr", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
    assert status == 200
    assert data["valid"] is True
    assert data["script_type"] == "P2TR (Taproot)"

    bad_status, bad_data = handle_query("unknown_mode", "abc")
    assert bad_status == 400
    assert "error" in bad_data
