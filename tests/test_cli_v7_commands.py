"""Unit tests for v5.0 CLI subcommands (ja4q, dnssec, spf-dmarc, jwt-check, huber-score, sprt, js-drift, shapley)."""

import base64
import json

from cti_core.cli import main


def test_cli_ja4q_and_dnssec(capsys):
    assert main(["ja4q", "q13_h3_8f1a2b3c4d5e_9a0b1c2d3e4f"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["penalty_score"] == 35.0

    assert main(["dnssec", "bogus", "--has-ds"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["is_anomalous"] is True
    assert out2["risk_penalty"] == 35.0


def test_cli_spf_dmarc_and_jwt(capsys):
    assert main(["spf-dmarc", "--spf", "v=spf1 +all", "--dmarc", "v=DMARC1; p=none"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["is_high_spoof_risk"] is True

    h = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    p = base64.urlsafe_b64encode(b'{"sub":"root"}').decode().rstrip("=")
    assert main(["jwt-check", f"{h}.{p}.sig"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["is_vulnerable"] is True
    assert out2["risk_penalty"] == 40.0


def test_cli_statistical_commands(capsys):
    assert main(["huber-score", "90,91,89,92,5"]) == 0
    huber = json.loads(capsys.readouterr().out)
    assert huber["outlier_count"] == 1

    assert main(["sprt", "1,1,1,1"]) == 0
    sprt = json.loads(capsys.readouterr().out)
    assert sprt["decision"] == "ACCEPT_MALICIOUS_H1"

    assert main(["js-drift", "0.8,0.1,0.1", "0.1,0.1,0.8"]) == 0
    jsd = json.loads(capsys.readouterr().out)
    assert jsd["is_drifted"] is True

    assert main(["shapley", "cisa_kev=0.9,abuseipdb=0.5"]) == 0
    shap = json.loads(capsys.readouterr().out)
    assert shap["shapley_values"]["cisa_kev"] > shap["shapley_values"]["abuseipdb"]
