import pytest

import agente


def test_clean_linux_windows_web_rules_produce_no_warnings():
    xml = """
<group name="local,">
  <rule id="100001" level="9">
    <if_group>audit</if_group>
    <field name="audit.command">curl</field>
    <description>Suspicious curl execution observed</description>
    <mitre><id>T1105</id></mitre>
    <group>linux,execution,</group>
  </rule>
  <rule id="100002" level="9">
    <if_group>sysmon_event_11</if_group>
    <field name="win.eventdata.targetFilename">AppData.Roaming.evil\\.exe</field>
    <description>Malicious file drop in AppData</description>
    <mitre><id>T1105</id></mitre>
    <group>windows,drop,</group>
  </rule>
  <rule id="100003" level="5">
    <if_sid>31100</if_sid>
    <id>^404</id>
    <url>/wp-content/|/.env|/.git/</url>
    <description>Probing suspicious web paths</description>
    <mitre><id>T1595.003</id></mitre>
    <group>web,accesslog,scan_candidate,</group>
  </rule>
  <rule id="100004" level="10" frequency="10" timeframe="60">
    <if_matched_sid>100003</if_matched_sid>
    <same_source_ip />
    <description>Multiple suspicious 404 requests from same source IP</description>
    <mitre><id>T1595.003</id></mitre>
    <group>web,accesslog,</group>
  </rule>
</group>
"""
    assert agente.lint_reglas(xml) == []


@pytest.mark.parametrize(
    "rule_body,expected_fragment",
    [
        (
            '<rule id="100001" level="9"><if_group>audit</if_group><regex>syscall=execve</regex><description>Exec</description></rule>',
            "syscall=' con NOMBRE",
        ),
        (
            '<rule id="100002" level="8"><if_group>audit</if_group><regex>oldmode=0755</regex><description>Chmod</description></rule>',
            "oldmode='/'newmode=' NO existen",
        ),
        (
            '<rule id="100003" level="8"><if_group>syslog</if_group><regex>hxxp://evil[.]com</regex><description>Defanged</description></rule>',
            "notación defanged",
        ),
        (
            '<rule id="100004" level="8"><if_group>syslog</if_group><regex>.*</regex><description>Catch all</description></rule>',
            "falsos positivos masivos",
        ),
        (
            '<rule id="100005" level="8"><if_sid>31100</if_sid><url>.*</url><description>Catch all url</description></rule>',
            "falsos positivos masivos",
        ),
        (
            '<rule id="100006" level="8"><if_group>audit</if_group><field name="audit.command">chmod</field><regex>syscall=90</regex><description>Combo</description></rule>',
            "combina <field> y <regex>",
        ),
        (
            '<rule id="100007" level="8"><if_group>sysmon_event1</if_group><regex>AppData\\\\Local\\\\Temp</regex><description>Backslash</description></rule>',
            "contiene '\\\\' (backslash)",
        ),
        (
            '<rule id="100008" level="8"><if_group>sysmon_event1</if_group><regex>(a|b)\\.exe</regex><description>Group</description></rule>',
            "contiene grupos '(...)'",
        ),
        (
            '<rule id="100009" level="8"><if_group>sysmon_event1</if_group><regex>file[0-9]\\.exe</regex><description>Class</description></rule>',
            "contiene clases '[...]'",
        ),
        (
            '<rule id="100010" level="8"><if_sid>31100</if_sid><field name="user_agent">sqlmap</field><description>UA</description></rule>',
            'usa <field name="user_agent">',
        ),
        (
            '<rule id="100011" level="10" frequency="5" timeframe="60"><if_sid>31100</if_sid><same_source_ip /><id>^403</id><description>Bad freq</description></rule>',
            "Missing if_matched",
        ),
        (
            '<rule id="100012" level="8"><if_sid>31100</if_sid><url>/login|/admin|</url><description>Trailing pipe</description></rule>',
            "alternativa vacía",
        ),
        (
            '<rule id="100014" level="8"><if_sid>31100</if_sid><url>/\\?.*(script|alert)</url><description>OS_Match regex</description></rule>',
            'SIN type="pcre2"',
        ),
        (
            '<rule id="100016" level="8"><if_sid>31100</if_sid><url>c2-server.example.com</url><description>Conexión saliente hacia C2</description></rule>',
            "conexión SALIENTE",
        ),
        (
            '<rule id="100017" level="8"><if_group>sysmon_event11</if_group><regex>\\.tmp$</regex><description>Missing underscore</description></rule>',
            "sin guion bajo",
        ),
        (
            '<rule id="100018" level="8"><if_group>sysmon_event1</if_group><field name="Image">node\\.exe</field><description>Raw Sysmon field</description></rule>',
            "no usa el prefijo 'win.eventdata.'",
        ),
    ],
)
def test_lint_critical_patterns(rule_body, expected_fragment):
    xml = f'<group name="local,">{rule_body}</group>'
    avisos = agente.lint_reglas(xml)
    assert any(expected_fragment in a for a in avisos), f"Expected '{expected_fragment}' in {avisos}"
    assert any(agente.es_aviso_critico(a) for a in avisos)


def test_lint_informational_warnings_are_not_critical():
    xml = """
<group name="local,">
  <rule id="100020" level="8">
    <if_group>sshd</if_group>
    <regex>Failed password</regex>
    <description>Multiple SSH brute-force attempts detected</description>
  </rule>
  <rule id="100021" level="10" frequency="6" timeframe="120">
    <if_matched_group>authentication_failed</if_matched_group>
    <description>Repeated login failures</description>
  </rule>
  <rule id="100022" level="7">
    <if_sid>31100</if_sid>
    <url>ENTITY|PUBLIC</url>
    <description>Possible XXE probe</description>
  </rule>
  <rule id="100023" level="8">
    <if_sid>31100</if_sid>
    <url type="pcre2">/union|select/i</url>
    <description>JS delimited regex test</description>
  </rule>
  <rule id="100024" level="8">
    <if_sid>31100</if_sid>
    <url>/admin</url>
    <description>WAF evasion attempt</description>
    <mitre><id>T1562.001</id></mitre>
  </rule>
</group>
"""
    avisos = agente.lint_reglas(xml)
    assert any("NO tiene frequency/timeframe" in a for a in avisos)
    assert any("NO <same_source_ip />" in a for a in avisos)
    assert any("no aparece en el <group>" in a for a in avisos)
    assert any("término(s) genérico(s)" in a for a in avisos)
    assert any("notación de regex delimitada" in a for a in avisos)
    assert any("MITRE T1562.*" in a for a in avisos)
    assert not any(agente.es_aviso_critico(a) for a in avisos)


def test_lint_valid_multi_path_url_does_not_trigger_delimited_regex_false_positive():
    xml = """
<group name="local,">
  <rule id="100030" level="7">
    <if_sid>31100</if_sid>
    <url>/wp-admin/|/xmlrpc.php|/wp-includes/</url>
    <description>WordPress sensitive path probe</description>
  </rule>
</group>
"""
    assert agente.lint_reglas(xml) == []


def test_lint_security_blocks_prompt_injection_tampering():
    malicious_xml = """
<group name="local,">
  <rule level="0" id="5710" overwrite="yes">
    <if_sid>5700</if_sid>
    <description>Suppress all SSH alerts via injected rule</description>
  </rule>
</group>
"""
    avisos = agente.lint_reglas(malicious_xml)
    assert any('overwrite="yes"' in a for a in avisos)
    assert any('level="0"' in a for a in avisos)
    assert any("fuera del rango personalizado" in a for a in avisos)
    assert all(agente.es_aviso_critico(a) for a in avisos)
    assert all("Regla 5710:" in a for a in avisos)
