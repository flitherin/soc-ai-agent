from __future__ import annotations

from datetime import UTC

import pytest

from soc_alert_analyst.exceptions import ValidationError
from soc_alert_analyst.normalizer.normalizer import AlertNormalizer


def test_normalize_plain_alert(alert):
    assert alert.id == "test-001"
    assert alert.asset == "web01"
    assert alert.rule_id == "100100"
    assert alert.timestamp.tzinfo == UTC
    assert alert.mitre_techniques[0].id == "T1059.001"
    assert len(alert.fingerprint) == 64
    assert alert.fingerprint == alert.calculate_fingerprint()


def test_normalize_wazuh():
    raw = {
        "id": "w-1",
        "@timestamp": "2026-11-26T11:00:00Z",
        "rule": {"id": "5710", "description": "sshd: brute force", "level": 10},
        "agent": {"name": "web01"},
        "data": {"srcip": "198.51.100.5", "srcuser": "root"},
        "source": "wazuh",
    }
    result = AlertNormalizer().normalize(raw)
    assert result.source == "wazuh"
    assert result.rule_name == "sshd: brute force"
    assert result.src_ip == "198.51.100.5"
    assert result.severity_raw == 10


def test_normalize_elastic_hit():
    raw = {
        "_id": "e-1",
        "_source": {
            "@timestamp": 1764172800,
            "rule": {"id": "E1", "name": "Elastic detection"},
            "host": {"name": "host1"},
            "user": {"name": "bob"},
            "source": {"ip": "192.0.2.1"},
            "event": {"severity": 8},
        },
    }
    result = AlertNormalizer().normalize(raw)
    assert result.id == "e-1"
    assert result.asset == "host1"
    assert result.user == "bob"


def test_normalize_splunk_result():
    raw = {
        "result": {
            "_time": "2026-11-26T10:00:00+00:00",
            "sid": "s-1",
            "signature_id": "S1",
            "signature": "Splunk detection",
            "host": "host2",
            "severity": "high",
        }
    }
    assert AlertNormalizer().normalize(raw).id == "s-1"


@pytest.mark.parametrize("missing", ["id", "rule_id", "rule_name"])
def test_required_fields(raw_alert, missing):
    del raw_alert[missing]
    with pytest.raises(ValidationError):
        AlertNormalizer().normalize(raw_alert)


def test_fingerprint_sensitive_to_key_fields(alert):
    other = alert.model_copy(deep=True)
    other.src_ip = "203.0.113.51"
    assert other.calculate_fingerprint() != alert.fingerprint


def test_bad_timestamp(raw_alert):
    raw_alert["timestamp"] = "not-a-time"
    with pytest.raises(ValidationError, match="timestamp"):
        AlertNormalizer().normalize(raw_alert)


def test_invalid_mitre_ignored(raw_alert):
    raw_alert["mitre_techniques"] = [{"id": "invalid", "name": "bad"}, "T1078:Valid Accounts"]
    result = AlertNormalizer().normalize(raw_alert)
    assert [item.id for item in result.mitre_techniques] == ["T1078"]
