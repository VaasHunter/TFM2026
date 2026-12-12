# Wazuh AI Detection Engineering Agent

> **Ownership & Project Context**
> This module (`wazuh/AGENTE IA/`) is **my core individual contribution** to the broader collaborative Master's Thesis CTI platform (`TFM2026`). While the rest of the team engineered the automated MISP-to-Wazuh IoC ingestion and Telegram alerting infrastructure (`misp/` and `wazuh/plataformaCTI/`), this Python agent automates **behavioral and TTP-based detection engineering**: translating unstructured Cyber Threat Intelligence (CTI) reports into validated **Sigma** and **Wazuh 4.x XML** rules, enforcing deterministic safety checks, and safely deploying them via the Wazuh REST API.

---

## Overview & Pipeline Architecture

SOC and Threat Intelligence analysts traditionally spend significant manual effort parsing threat advisories, mapping TTPs to MITRE ATT&CK, authoring Sigma/SIEM logic tailored to platform decoders, and validating syntax before deployment. This agent automates the full lifecycle in two LLM calls per report, wrapped in deterministic sanitization, linting, human approval, and rollback controls.

```mermaid
flowchart TD
    A["CTI Report (PDF / TXT)"] --> B["Text Extraction, Size Cap & SHA-256 Dedup"]
    B --> C["Prompt Injection Sanitization (INFORME delimiter stripping)"]
    C --> D["Gemini Call 1: Structured Analysis (ANALYSIS_SCHEMA)"]
    D --> E["Target Profile (windows / linux / web / generic), MITRE ATT&CK, IOCs & Sigma YAML"]
    E --> F["Local Sigma YAML & Schema Check (PyYAML)"]
    E --> G["Gemini Call 2: Wazuh 4.x XML Rule Generation"]
    G --> H["Deterministic XML Sanitizer & 25-Check Custom Linter (0 LLM calls)"]
    H --> I{"Critical Lint Failures?"}
    I -- "Yes (Attempt 1)" --> J["Reinforced Prompt Auto-Retry (Max 2 Attempts)"]
    J --> H
    I -- "No / Max Retries Reached" --> K{"Approval Gate (Interactive HITL or Conservative --auto)"}
    K -- "Rejected / Blocked by Critical Lint" --> L["Hold Locally in pending_review/ (No Manager Changes)"]
    K -- "Approved" --> M["PUT /rules/files/{file} (Wazuh REST API)"]
    M --> N{"PUT Error / HTTP Error?"}
    N -- "Yes (e.g., API 1113)" --> O["Automatic DELETE Rollback"]
    N -- "No" --> P["GET /manager/configuration/validation"]
    P --> Q{"Semantic Validation OK?"}
    Q -- "No" --> O
    Q -- "Yes" --> R["PUT /manager/restart"]
    R --> S{"Restart OK?"}
    S -- "No" --> O
    S -- "Yes" --> T["GET /rules?rule_ids=... (Post-Restart Active Verification)"]
    T --> U["Update Audit Trail (rules_repo.json)"]
```

---

## AI Safety, LLM Hardening & Guardrails

Because LLMs ingest untrusted external threat reports and emit production SIEM configuration, the agent enforces **defense-in-depth** so malformed or adversarially manipulated model outputs cannot crash `wazuh-manager` or silently blind detections:

| Layer | Control Implemented | Threat / Failure Mode Mitigated |
| :--- | :--- | :--- |
| **Input & Prompt Boundary** | `MAX_INPUT_BYTES` (20 MB), `MAX_CHARS` (30,000), `_sanitizar_informe()` strips literal `<INFORME>` / `</INFORME>` tags, low `temperature=0.1`, explicit `HttpOptions` timeout (`GEMINI_TIMEOUT_SECONDS`). | Indirect prompt injection via delimiter breakout; memory exhaustion / DoS on oversized PDFs; hung cron runs. |
| **Structured Output Decoding** | Call 1 enforces `ANALYSIS_SCHEMA` via Gemini `response_schema` JSON decoding; `parsear_respuesta()` provides defensive recovery if truncated. | Schema drift, missing `os_detectado` profile routing, or unparseable JSON breaking downstream logic. |
| **Deterministic XML & Sigma Sanitizers** | `defusedxml` parsing (plus explicit rejection of `<!DOCTYPE>` / `<!ENTITY>`); tag-scoped XML entity escaping (`_escapar_caracteres_xml`); context-aware IOC refanging (`hxxp`, `[.]` -> `\.` in regex vs `.` in OS_Match `<url>`); automated repair of `auditd`->`audit`, Sysmon 10–26 `_` groups, `win.eventdata.*` field mappings, and unclosed tags; Sigma YAML schema check (`title`, `logsource`, `detection.condition`, banning `pass` values). | XXE / Billion Laughs XML bombs; raw attack payloads (`<!ENTITY`, `<script>`) breaking entire rule files; silent OS_Match misses; unvalidated Sigma artifacts. |
| **25-Check Custom Linter (`0` LLM tokens)** | Deterministic static checks across 19 rule groups catching `OS_Regex` vs `PCRE2` vs `OS_Match` mismatches, illegal `<field>`+`<regex>` combos, missing `if_matched_sid`/`<same_source_ip />` on `frequency` rules, hallucinated Sysmon/auditd/web fields, catch-all `.*` or empty `|` branches, and MITRE semantic mismatches (e.g., `T1562` on WAF evasion). **Security rules (Check 19)** flag `overwrite="yes"`, `level="0"`, and non-custom rule IDs (`< 100000`) as critical blocks. | Manager boot failures (`wazuh-analysisd` rejection); silent rules that never trigger; alert storms; LLM-induced rule suppression/overwrite via indirect prompt injection. |
| **Approval Gate & Atomic State** | Interactive Human-in-the-Loop (`s`/`n`) previewing normalized rule IDs and lint findings before writing; `--auto` mode strictly refuses to deploy any batch with critical lint findings; PID-aware fail-closed lock (`_bloqueo_repo`) + atomic writes (`os.replace`). | Unreviewed deployment of risky rules; concurrent instance ID collisions; corrupted `rules_repo.json`. |
| **Fail-Closed Transport & Auto-Rollback** | `WAZUH_VERIFY_SSL=true` by default; URL-encoded filenames; automatic `DELETE /rules/files/{name}` rollback on PUT failure (including error `1113`), pre-restart semantic validation failure (`GET /manager/configuration/validation`), or restart failure; post-restart polling (`GET /rules?rule_ids=...`) confirming all batch rules are active. | MITM on Wazuh credentials/rules; leftover broken XML "landmines" preventing `wazuh-manager` restart; silent deployment failures. |

---

## End-to-End Validation

> **Reference Artifacts & OPSEC:** Both scenarios below were validated against a Wazuh 4.13.1 lab manager during the thesis project. To enable immediate offline inspection and automated CI verification without exposing live lab credentials or internal host details, sanitized reference CTI inputs, validated Sigma YAML rules, Wazuh 4.x XML rulesets, and expected Wazuh alert JSON schemas are archived under [`examples/`](./examples/).

### Test Case 1: OtterCookie Infostealer (Windows / Sysmon)

- **Input Artifact:** [`examples/ottercookie/cti_report.txt`](./examples/ottercookie/cti_report.txt) — CTI summary covering Node.js/encoded PowerShell staging under `%APPDATA%\Roaming\`, temporary credential/wallet harvesting files, and Registry `Run` key persistence (`T1059.007`, `T1059.001`, `T1555.003`, `T1547.001`).
- **Generated Sigma Rule:** [`examples/ottercookie/sigma_rule.yml`](./examples/ottercookie/sigma_rule.yml) (validated offline via `--validate-sigma`).
- **Generated Wazuh XML (`100101`–`100103`):** [`examples/ottercookie/wazuh_rules.xml`](./examples/ottercookie/wazuh_rules.xml) — uses Sysmon profiles (`sysmon_event1`, `sysmon_event_11`, `sysmon_event_13`) and Wazuh-decoded `win.eventdata.*` fields without illegal `<field>`+`<regex>` mixing:
  ```xml
  <rule id="100101" level="9">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.commandLine">node\.exe.*AppData.Roaming|powershell\.exe.*-enc.*AppData</field>
    <description>OtterCookie Infostealer — Suspicious Node.js or encoded PowerShell execution from user AppData</description>
    <mitre><id>T1059.007</id></mitre>
    <group>windows,ottercookie,execution,</group>
  </rule>
  ```
- **Safe Lab Verification (benign telemetry simulation — no malware executed):**
  ```powershell
  # Execute a benign Node.js script from %APPDATA%\Roaming\ on a Sysmon-monitored Windows host to trigger rule 100101
  mkdir "$env:APPDATA\OtterCookieLabTest" -Force | Out-Null
  Set-Content "$env:APPDATA\OtterCookieLabTest\benign_test.js" "console.log('OtterCookie benign detection test');"
  node.exe "$env:APPDATA\OtterCookieLabTest\benign_test.js"
  ```
- **Expected Wazuh Alert Schema:** [`examples/ottercookie/expected_alert_schema.json`](./examples/ottercookie/expected_alert_schema.json) (`rule.id: "100101"`, `rule.level: 9`, MITRE `T1059.007`).

### Test Case 2: Automated SSH Brute-Force & Authorized Keys Persistence (Linux)

- **Input Artifact:** [`examples/ssh_bruteforce/cti_report.txt`](./examples/ssh_bruteforce/cti_report.txt) — CTI summary covering high-velocity SSH password guessing (`T1110.001`) followed by `.ssh/authorized_keys` persistence (`T1098.004`).
- **Generated Sigma Rule:** [`examples/ssh_bruteforce/sigma_rule.yml`](./examples/ssh_bruteforce/sigma_rule.yml).
- **Generated Wazuh XML (`100201`–`100203`):** [`examples/ssh_bruteforce/wazuh_rules.xml`](./examples/ssh_bruteforce/wazuh_rules.xml) — pairs a base `sshd` failure rule (`100201`) with a correlated escalation rule (`100202`, `frequency="8" timeframe="120"`, `<if_matched_sid>100201</if_matched_sid>`, `<same_source_ip />`) and a `syscheck` FIM rule (`100203`) for `.ssh/authorized_keys`:
  ```xml
  <rule id="100202" level="10" frequency="8" timeframe="120">
    <if_matched_sid>100201</if_matched_sid>
    <same_source_ip />
    <description>Multiple SSH failed password attempts from the same source IP — SSH brute-force detected</description>
    <mitre><id>T1110.001</id></mitre>
    <group>linux,sshd,authentication_failures,</group>
  </rule>
  ```
- **Safe Lab Verification:**
  ```bash
  # Generate benign failed SSH authentication events against a lab host (or replay through wazuh-logtest)
  for i in $(seq 1 9); do
    logger -t sshd "Failed password for invalid user labtest from 198.51.100.10 port 54321 ssh2"
  done
  ```
- **Expected Wazuh Alert Schema:** [`examples/ssh_bruteforce/expected_alert_schema.json`](./examples/ssh_bruteforce/expected_alert_schema.json) (`rule.id: "100202"`, `rule.level: 10`, `rule.frequency: 8`, MITRE `T1110.001`).

---

## Quickstart & Reproducibility

### 1. Installation

- **Prerequisites:** Python 3.9+, a [Google Gemini API key](https://aistudio.google.com), and (for automated deployment) a Wazuh 4.x Manager with the REST API enabled (validated against Wazuh 4.13.1).

```bash
git clone https://github.com/VaasHunter/TFM2026.git
cd "TFM2026/wazuh/AGENTE IA"

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Configuration

Copy the environment template and populate your credentials (`.env` is excluded by `.gitignore`):

```bash
cp .env.example .env
```

| Variable | Default | Description |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | *(required)* | Google Gemini API key. |
| `GEMINI_MODEL` | `gemini-2.5-flash-lite` | Gemini model ID used for both analysis and XML generation. |
| `GEMINI_TIMEOUT_SECONDS` | `60` | HTTP request timeout (seconds) enforced on Gemini SDK calls. |
| `WAZUH_API_URL` | `https://wazuh-manager.example.local:55000` | Wazuh Manager REST API base URL. |
| `WAZUH_API_USER` / `WAZUH_API_PASS` | `wazuh` / `""` | Wazuh API credentials. If `WAZUH_API_PASS` is empty, rules are saved locally and manual `scp`/`ssh` commands are printed. |
| `WAZUH_VERIFY_SSL` | `true` | TLS certificate verification (**fail-closed**). Set to `false` only in isolated labs using self-signed certificates. |
| `WAZUH_SSH_USER` / `WAZUH_SSH_HOST` | `analyst` / `wazuh-manager.example.local` | Host/user printed in manual fallback instructions. |

### 3. Running the Agent

- **Interactive HITL mode** (drop `.pdf` or `.txt` reports into `inputs/`):
  ```bash
  python3 agente.py
  ```
- **Non-interactive batch/cron mode** (skips previously hashed reports; refuses auto-upload if any critical lint warning is present):
  ```bash
  python3 agente.py --auto
  ```
- **Offline validation without API keys** (inspect any Wazuh XML or Sigma YAML locally):
  ```bash
  python3 agente.py --lint-only examples/ottercookie/wazuh_rules.xml
  python3 agente.py --validate-sigma examples/ottercookie/sigma_rule.yml
  ```

### 4. Running Automated Tests & Linter

```bash
pip install -e ".[dev]"
ruff check .
pytest -v
```

### 5. Runtime Artifacts (Git-Ignored)

- `inputs/` — Drop CTI PDF or TXT reports here (auto-created on startup).
- `pending_review/` — Stores generated `regla_<ID>.json` (analysis, IOCs, Sigma) and `regla_<ID>_wazuh.xml` files.
- `rules_repo.json` — Atomic state tracking assigned IDs, input SHA-256 hashes (deduplication), IOCs, and deployment state (`guardado_local`, `activa`, `fallida_subida`, `pendiente_manual`, `revision_manual`).

---

## License

Distributed under the MIT License. See [`LICENSE`](../../LICENSE) for full terms.
