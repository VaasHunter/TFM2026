import io
import json
import re
import ssl
import urllib.error
from pathlib import Path

import agente


class _FakeResponse:
    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _write_sample_xml(tmp_path: Path) -> str:
    xml_file = tmp_path / "regla_100001_wazuh.xml"
    xml_file.write_text(
        '<group name="local,"><rule id="100001" level="9"><if_group>sshd</if_group>'
        '<regex>Failed password</regex><description>Test rule</description></rule></group>',
        encoding="utf-8",
    )
    return str(xml_file)


def test_ssl_context_defaults_to_strict_verification(monkeypatch):
    monkeypatch.setattr(agente, "WAZUH_VERIFY_SSL", True)
    ctx = agente._ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

    monkeypatch.setattr(agente, "WAZUH_VERIFY_SSL", False)
    monkeypatch.setattr(agente, "_SSL_WARNED", False)
    ctx_lab = agente._ssl_context()
    assert ctx_lab.verify_mode == ssl.CERT_NONE
    assert ctx_lab.check_hostname is False


def test_subir_regla_wazuh_api_happy_path(tmp_path, monkeypatch):
    xml_path = _write_sample_xml(tmp_path)
    calls = []

    def fake_urlopen(req, context=None, timeout=None):
        calls.append((req.get_method(), req.full_url))
        if req.full_url.endswith("/security/user/authenticate"):
            return _FakeResponse({"data": {"token": "jwt-token"}})
        if "/rules/files/" in req.full_url and req.get_method() == "PUT":
            return _FakeResponse({"error": 0})
        if req.full_url.endswith("/manager/configuration/validation"):
            return _FakeResponse({"error": 0, "data": {"total_failed_items": 0, "affected_items": [{"status": "OK"}]}})
        if req.full_url.endswith("/manager/restart"):
            return _FakeResponse({"error": 0})
        if "/rules?rule_ids=" in req.full_url:
            return _FakeResponse({"data": {"total_affected_items": 2}})
        raise AssertionError(f"Unexpected URL: {req.full_url}")

    monkeypatch.setattr(agente, "WAZUH_API_URL", "https://wazuh.example.local:55000/")
    monkeypatch.setattr(agente, "WAZUH_API_PASS", "test-pass")
    monkeypatch.setattr(agente.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(agente.time, "sleep", lambda _: None)

    ok = agente.subir_regla_wazuh_api(xml_path, "regla_100001_wazuh.xml", [100001, 100002])
    assert ok is True
    assert not any(m == "DELETE" for m, _ in calls)
    assert any(u.endswith("/rules?rule_ids=100001,100002") for _, u in calls)


def test_subir_regla_wazuh_api_rollbacks_on_put_error_1113(tmp_path, monkeypatch):
    xml_path = _write_sample_xml(tmp_path)
    calls = []

    def fake_urlopen(req, context=None, timeout=None):
        calls.append((req.get_method(), req.full_url))
        if req.full_url.endswith("/security/user/authenticate"):
            return _FakeResponse({"data": {"token": "jwt-token"}})
        if "/rules/files/" in req.full_url and req.get_method() == "PUT":
            return _FakeResponse({"error": 1113, "message": "XML syntax error"})
        if "/rules/files/" in req.full_url and req.get_method() == "DELETE":
            return _FakeResponse({"error": 0})
        raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

    monkeypatch.setattr(agente, "WAZUH_API_PASS", "test-pass")
    monkeypatch.setattr(agente.urllib.request, "urlopen", fake_urlopen)

    ok = agente.subir_regla_wazuh_api(xml_path, "regla_100001_wazuh.xml", 100001)
    assert ok is False
    assert ("DELETE", f"{agente.WAZUH_API_URL.rstrip('/')}/rules/files/regla_100001_wazuh.xml") in calls


def test_subir_regla_wazuh_api_rollbacks_on_put_http_error(tmp_path, monkeypatch):
    xml_path = _write_sample_xml(tmp_path)
    calls = []

    def fake_urlopen(req, context=None, timeout=None):
        calls.append((req.get_method(), req.full_url))
        if req.full_url.endswith("/security/user/authenticate"):
            return _FakeResponse({"data": {"token": "jwt-token"}})
        if "/rules/files/" in req.full_url and req.get_method() == "PUT":
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(b'{"error": 1113}'))
        if "/rules/files/" in req.full_url and req.get_method() == "DELETE":
            return _FakeResponse({"error": 0})
        raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

    monkeypatch.setattr(agente, "WAZUH_API_PASS", "test-pass")
    monkeypatch.setattr(agente.urllib.request, "urlopen", fake_urlopen)

    ok = agente.subir_regla_wazuh_api(xml_path, "regla_100001_wazuh.xml", 100001)
    assert ok is False
    assert any(m == "DELETE" for m, _ in calls)


def test_subir_regla_wazuh_api_rollbacks_when_validation_fails_without_restart(tmp_path, monkeypatch):
    xml_path = _write_sample_xml(tmp_path)
    calls = []

    def fake_urlopen(req, context=None, timeout=None):
        calls.append((req.get_method(), req.full_url))
        if req.full_url.endswith("/security/user/authenticate"):
            return _FakeResponse({"data": {"token": "jwt-token"}})
        if "/rules/files/" in req.full_url and req.get_method() == "PUT":
            return _FakeResponse({"error": 0})
        if req.full_url.endswith("/manager/configuration/validation"):
            return _FakeResponse({"error": 0, "data": {"total_failed_items": 1, "failed_items": [{"error": "bad"}]}})
        if "/rules/files/" in req.full_url and req.get_method() == "DELETE":
            return _FakeResponse({"error": 0})
        raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

    monkeypatch.setattr(agente, "WAZUH_API_PASS", "test-pass")
    monkeypatch.setattr(agente.urllib.request, "urlopen", fake_urlopen)

    ok = agente.subir_regla_wazuh_api(xml_path, "regla_100001_wazuh.xml", 100001)
    assert ok is False
    assert any(m == "DELETE" for m, _ in calls)
    assert not any(u.endswith("/manager/restart") for _, u in calls)


def test_subir_regla_wazuh_api_rollbacks_when_restart_fails(tmp_path, monkeypatch):
    xml_path = _write_sample_xml(tmp_path)
    calls = []

    def fake_urlopen(req, context=None, timeout=None):
        calls.append((req.get_method(), req.full_url))
        if req.full_url.endswith("/security/user/authenticate"):
            return _FakeResponse({"data": {"token": "jwt-token"}})
        if "/rules/files/" in req.full_url and req.get_method() == "PUT":
            return _FakeResponse({"error": 0})
        if req.full_url.endswith("/manager/configuration/validation"):
            return _FakeResponse({"error": 0, "data": {"total_failed_items": 0, "affected_items": [{"status": "OK"}]}})
        if req.full_url.endswith("/manager/restart"):
            return _FakeResponse({"error": 1, "message": "Restart failed"})
        if "/rules/files/" in req.full_url and req.get_method() == "DELETE":
            return _FakeResponse({"error": 0})
        raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

    monkeypatch.setattr(agente, "WAZUH_API_PASS", "test-pass")
    monkeypatch.setattr(agente.urllib.request, "urlopen", fake_urlopen)

    ok = agente.subir_regla_wazuh_api(xml_path, "regla_100001_wazuh.xml", 100001)
    assert ok is False
    assert any(m == "DELETE" for m, _ in calls)


def test_verificar_regla_activa_fails_fast_on_auth_error(monkeypatch):
    attempts = [0]

    def fake_urlopen(req, context=None, timeout=None):
        attempts[0] += 1
        raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, io.BytesIO(b""))

    monkeypatch.setattr(agente.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(agente.time, "sleep", lambda _: None)

    ctx = agente._ssl_context()
    assert agente.verificar_regla_activa("bad-token", ctx, 100001, timeout=90) is False
    assert attempts[0] == 1


def test_examples_pass_offline_lint_and_sigma_validation():
    base = Path(__file__).resolve().parent.parent / "examples"
    expected_rule_ids = {
        "ottercookie": "100101",
        "ssh_bruteforce": "100202",
    }
    for case, expected_id in expected_rule_ids.items():
        xml_path = base / case / "wazuh_rules.xml"
        sigma_path = base / case / "sigma_rule.yml"
        schema_path = base / case / "expected_alert_schema.json"

        xml_text = xml_path.read_text(encoding="utf-8")
        assert agente.ejecutar_lint_only(str(xml_path)) == 0
        assert agente.ejecutar_validate_sigma(str(sigma_path)) == 0
        assert agente.lint_reglas(xml_text) == []

        alert_schema = json.loads(schema_path.read_text(encoding="utf-8"))
        assert alert_schema["rule"]["id"] == expected_id

        if case == "ottercookie":
            m_field = re.search(
                r'<field name="win\.eventdata\.commandLine">(.*?)</field>',
                xml_text,
            )
            assert m_field is not None
            cmdline = alert_schema["data"]["win"]["eventdata"]["commandLine"]
            assert re.search(m_field.group(1), cmdline, re.IGNORECASE) is not None

