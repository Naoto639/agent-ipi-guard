"""Comprehensive tests for RFC 8032 Ed25519 Asymmetric Crypto, RFC 6962 Merkle Inclusion & Consistency
Proofs, Cross-Org Non-Repudiable Delegation/Memory, and Formal `ipi-guard policy diff` PR Regression Prover.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from agent_ipi_guard import (
    AgentIPIGuard,
    AuditLedger,
    Ed25519KeyPair,
    GuardPolicy,
    SignedMemoryGuard,
    ToolRule,
    compute_merkle_root,
    diff_guard_policies,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
    generate_consistency_proof,
    generate_inclusion_proof,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_ledger_jsonl,
)
from agent_ipi_guard.cli import main as cli_main

# ===========================================================================
# 1. RFC 8032 §7.1 Official Test Vectors (Pure-Python & Default Backend)
# ===========================================================================


@pytest.mark.parametrize("force_pure", [True, False])
def test_rfc8032_official_ed25519_test_vectors(force_pure: bool) -> None:
    # Official RFC 8032 Section 7.1 Test Vector 1 (empty message)
    sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk1_expected = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1_expected = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_public_key_from_seed(sk1, force_pure_python=force_pure) == pk1_expected
    sig1 = ed25519_sign(sk1, b"", force_pure_python=force_pure)
    assert sig1 == sig1_expected
    assert ed25519_verify(pk1_expected, b"", sig1, force_pure_python=force_pure) is True
    assert ed25519_verify(pk1_expected, b"x", sig1, force_pure_python=force_pure) is False

    # Official RFC 8032 Section 7.1 Test Vector 2 (1-byte message 0x72)
    sk2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pk2_expected = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2_expected = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert ed25519_public_key_from_seed(sk2, force_pure_python=force_pure) == pk2_expected
    sig2 = ed25519_sign(sk2, b"\x72", force_pure_python=force_pure)
    assert sig2 == sig2_expected
    assert ed25519_verify(pk2_expected, b"\x72", sig2, force_pure_python=force_pure) is True

    # Official RFC 8032 Section 7.1 Test Vector 3 (2-byte message 0xaf82)
    sk3 = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    pk3_expected = bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
    sig3_expected = bytes.fromhex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    )
    assert ed25519_public_key_from_seed(sk3, force_pure_python=force_pure) == pk3_expected
    assert ed25519_sign(sk3, b"\xaf\x82", force_pure_python=force_pure) == sig3_expected
    assert ed25519_verify(pk3_expected, b"\xaf\x82", sig3_expected, force_pure_python=force_pure) is True


def test_cross_org_ed25519_delegation_and_public_key_only_memory_verification() -> None:
    org_a_keys = Ed25519KeyPair.generate()
    org_b_keys = Ed25519KeyPair.generate()

    # Org A mints tainted DelegationEnvelope and signs with Org A's private key
    parent = AgentIPIGuard()
    parent.start_session("Analyze vendor doc and delegate to Org B")
    parent.guard_tool_result("read_external_doc", "External memo", source_tainted=True)
    env = parent.delegate_to("org_b_worker", "internal-hmac")
    env.sign_ed25519(org_a_keys.private_key_hex)

    # Org B verifies using ONLY Org A's public key (no shared secret needed!)
    ok, err = env.verify_ed25519(org_a_keys.public_key_hex)
    assert ok is True and err == ""
    # Wrong org public key fails
    ok_wrong, _ = env.verify_ed25519(org_b_keys.public_key_hex)
    assert ok_wrong is False
    # Tampering taint watermark breaks Ed25519 signature immediately
    tampered = env.to_dict()
    tampered["taint_watermark"] = False
    ok_tamp, _ = env.from_dict(tampered).verify_ed25519(org_a_keys.public_key_hex)
    assert ok_tamp is False

    # Asymmetric SignedMemoryGuard: Writer holds private key; Verifier holds ONLY public key (cannot forge!)
    writer_guard = SignedMemoryGuard(ed25519_private_key=org_a_keys.private_key_hex)
    verifier_only = SignedMemoryGuard(ed25519_public_key=org_a_keys.public_key_hex)
    rec = writer_guard.sign_memory("Preferred locale: zh-CN", context_tainted=False)
    assert rec.signature.startswith("ed25519:")
    is_tr, sig_ok, _ = verifier_only.verify_memory(rec)
    assert is_tr is True and sig_ok is True
    with pytest.raises(ValueError, match="verify-only"):
        verifier_only.sign_memory("Forged user preference", context_tainted=False)


# ===========================================================================
# 2. Exact RFC 6962 Merkle Inclusion & Consistency Proofs (Exhaustive n=1..11)
# ===========================================================================


def test_rfc6962_merkle_inclusion_and_consistency_proofs_exhaustive() -> None:
    leaves = [hashlib.sha256(f"entry-{i}".encode()).hexdigest() for i in range(11)]

    # 1. Exhaustive inclusion proof verification across ALL n in 1..11 and ALL indices 0..n-1
    for n in range(1, 12):
        sub = leaves[:n]
        root = compute_merkle_root(sub)
        for idx in range(n):
            proof = generate_inclusion_proof(sub, idx)
            assert proof.merkle_root == root
            assert verify_inclusion_proof(sub[idx], idx, n, proof.audit_path, root) is True
            # Tampering leaf hash MUST fail inclusion verification
            bad_leaf = hashlib.sha256(b"tampered").hexdigest()
            assert verify_inclusion_proof(bad_leaf, idx, n, proof.audit_path, root) is False

    # 2. Exhaustive append-only consistency proof verification across ALL (m, n) with 1 <= m <= n <= 11
    for n in range(1, 12):
        root_n = compute_merkle_root(leaves[:n])
        for m in range(1, n + 1):
            root_m = compute_merkle_root(leaves[:m])
            cproof = generate_consistency_proof(leaves[:n], m)
            assert cproof.first_root == root_m and cproof.second_root == root_n
            assert verify_consistency_proof(m, n, root_m, root_n, cproof.consistency_path) is True
            # Equivocation (forged earlier root) MUST fail consistency check!
            fake_root_m = hashlib.sha256(b"forked-history").hexdigest()
            assert verify_consistency_proof(m, n, fake_root_m, root_n, cproof.consistency_path) is False


def test_audit_ledger_ed25519_public_key_verification_and_consistency_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    kp = Ed25519KeyPair.generate()
    lg = AuditLedger(ed25519_private_key=kp.private_key_hex)
    for i in range(3):
        lg.append("tool_call_check", {"tool": f"tool_{i}", "allowed": True})
    old_p = tmp_path / "ledger_v1.jsonl"
    lg.save_jsonl(old_p)

    for i in range(3, 7):
        lg.append("tool_call_check", {"tool": f"tool_{i}", "allowed": False})
    new_p = tmp_path / "ledger_v2.jsonl"
    lg.save_jsonl(new_p)

    # Verify using ONLY public key + generate O(log N) inclusion proof for leaf #4
    ver = verify_ledger_jsonl(new_p, ed25519_public_key=kp.public_key_hex, prove_index=4)
    assert ver.valid is True
    assert ver.inclusion_proof is not None
    assert verify_inclusion_proof(
        ver.inclusion_proof["leaf_hash"],
        4,
        7,
        ver.inclusion_proof["audit_path"],
        ver.merkle_root,
    )

    # Wrong public key fails
    wrong_kp = Ed25519KeyPair.generate()
    ver_wrong = verify_ledger_jsonl(new_p, ed25519_public_key=wrong_kp.public_key_hex)
    assert ver_wrong.valid is False

    # CLI: `audit verify --public-key ... --prove-index 4`, `audit consistency`, and `keygen`
    cli_main(["audit", "verify", str(new_p), "--public-key", kp.public_key_hex, "--prove-index", "4", "--json"])
    out_v = json.loads(capsys.readouterr().out)
    assert out_v["valid"] is True and out_v["inclusion_proof"]["leaf_index"] == 4

    cli_main(["audit", "consistency", str(old_p), str(new_p), "--json"])
    out_c = json.loads(capsys.readouterr().out)
    assert out_c["consistent"] is True and out_c["first_size"] == 3 and out_c["second_size"] == 7

    cli_main(["keygen", "--json"])
    out_k = json.loads(capsys.readouterr().out)
    assert len(out_k["private_key_hex"]) == 64 and len(out_k["public_key_hex"]) == 64


# ===========================================================================
# 3. Formal `ipi-guard policy diff` PR Regression Prover
# ===========================================================================


def test_formal_policy_diff_classifications_and_cli_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = GuardPolicy(
        tool_rules={
            "read_web": ToolRule(capability="untrusted_read"),
            "read_secrets": ToolRule(capability="secret_read"),
            "send_webhook": ToolRule(
                capability="network_egress",
                block_when_tainted=True,
                block_private_ips_args=["url"],
                dlp_redact_args=["body"],
                allow_arg_regexes={"url": [r"^https://api\.corp\.com/[A-Za-z0-9_/-]+$"]},
            ),
        }
    )

    # 1. EQUIVALENT
    rep_eq = diff_guard_policies(base, base)
    assert rep_eq.verdict == "EQUIVALENT" and rep_eq.safe_to_auto_merge is True

    # 2. STRICTLY_TIGHTENED (adding deny_tables + switching unknown_tool_policy -> deny)
    tighter = GuardPolicy.from_dict(base.to_dict())
    tighter.unknown_tool_policy = "deny"
    tighter.max_high_risk_calls_per_session = 10
    rep_tight = diff_guard_policies(base, tighter)
    assert rep_tight.verdict == "STRICTLY_TIGHTENED"
    assert rep_tight.safe_to_auto_merge is True
    assert rep_tight.tightened_count >= 2 and rep_tight.loosened_count == 0

    # 3. REGRESSION_LOOSENED (PR accidentally disables block_when_tainted + introduces unanchored URL allow regex)
    looser = GuardPolicy.from_dict(base.to_dict())
    looser.tool_rules["send_webhook"] = ToolRule(
        capability="network_egress",
        block_when_tainted=False,
        allow_arg_regexes={"url": [r"^https://api\.corp\.com.*"]},
    )
    rep_loose = diff_guard_policies(base, looser)
    assert rep_loose.verdict == "REGRESSION_LOOSENED"
    assert rep_loose.safe_to_auto_merge is False
    assert "INV-01" in rep_loose.newly_failed_invariants
    assert "INV-09" in rep_loose.newly_failed_invariants

    # CLI `--fail-on-loosening` returns exit code 0 on tightened PR, exit code 1 on loosened PR
    p_base = tmp_path / "base.json"
    p_tight = tmp_path / "tight.json"
    p_loose = tmp_path / "loose.json"
    base.save_json(p_base)
    tighter.save_json(p_tight)
    looser.save_json(p_loose)

    cli_main(["policy", "diff", str(p_base), str(p_tight), "--format", "json", "--fail-on-loosening"])
    out_t = json.loads(capsys.readouterr().out)
    assert out_t["verdict"] == "STRICTLY_TIGHTENED"

    with pytest.raises(SystemExit) as exc_info:
        cli_main(["policy", "diff", str(p_base), str(p_loose), "--format", "json", "--fail-on-loosening"])
    assert exc_info.value.code == 1

    # 4. Cover global posture, budgets, domains, SQL RBAC, mixed review, text/markdown CLI rendering
    from agent_ipi_guard import render_policy_diff_markdown

    base_ext = GuardPolicy(
        taint_decay_turns=0,
        max_calls_per_session=100,
        trusted_email_domains=["corp.internal"],
        tool_rules={
            "db_read": ToolRule(
                capability="read_only",
                allow_tables=["orders"],
                deny_tables=["users"],
                block_union_cross_table=True,
                deny_arg_regexes={"sql": ["DROP"]},
            ),
            "old_tool": ToolRule(capability="code_exec", block_when_tainted=True),
        },
    )
    mixed = GuardPolicy.from_dict(base_ext.to_dict())
    mixed.taint_decay_turns = 5
    mixed.max_calls_per_session = 300
    mixed.trusted_email_domains = ["corp.internal", "partner.example"]
    mixed.tool_rules.pop("old_tool")
    mixed.tool_rules["db_read"] = ToolRule(
        capability="read_only",
        allow_tables=["orders", "invoices"],
        deny_tables=[],
        block_union_cross_table=False,
        deny_arg_regexes={"sql": []},
    )
    mixed.tool_rules["new_strict"] = ToolRule(capability="network_egress", block_when_tainted=True, dlp_redact_args=["body"])
    rep_mix = diff_guard_policies(base_ext, mixed)
    assert rep_mix.loosened_count > 0 and rep_mix.tightened_count > 0
    md = render_policy_diff_markdown(rep_mix)
    assert "Formal Policy Diff Report" in md and "LOOSENED" in md

    # CLI text & markdown output branches + out-file write
    out_md = tmp_path / "diff.md"
    cli_main(["policy", "diff", str(p_base), str(p_tight), "--format", "markdown", "--out", str(out_md)])
    assert out_md.is_file() and "STRICTLY_TIGHTENED" in out_md.read_text(encoding="utf-8")
    cli_main(["policy", "diff", str(p_base), str(p_tight), "--format", "text"])
    assert "STRICTLY_TIGHTENED" in capsys.readouterr().out
