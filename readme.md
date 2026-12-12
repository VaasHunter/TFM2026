# TFM2026: Automated CTI Platform & AI Detection Engineering Agent

> **Project Scope & Ownership**
> This repository contains a collaborative Master's Thesis (`TFM2026`) cybersecurity platform focused on threat intelligence and automated detection for the Spanish logistics sector:
> - **My Core Contribution — AI Detection Engineering Agent ([`wazuh/AGENTE IA/`](./wazuh/AGENTE%20IA/)):** Designed and implemented the Python + Google Gemini agent (`agente.py`), deterministic rule sanitizer and 25-check custom linter, Sigma/XML validators, Human-in-the-Loop approval gate, Wazuh REST API deployment pipeline with automatic rollback, automated `pytest` suite, and offline CLI tooling.
> - **Broader Team Platform — MISP, Wazuh & Telegram CTI Infrastructure ([`misp/`](./misp/) & [`wazuh/plataformaCTI/`](./wazuh/plataformaCTI/)):** Built and maintained by the broader thesis team to collect OSINT/dark-web/EASM intelligence into MISP, deduplicate IoCs, and dispatch proactive Telegram alerts via Wazuh; documented below to show how the AI Detection Agent integrates into the shared Wazuh SIEM Manager.

---

## Unified Architecture & Integration

Both components operate complementarily around a shared **Wazuh SIEM Manager**:
- The **Team CTI Platform** ingests IoCs and event metadata from 9 collectors into MISP, pulls tagged events into `/var/ossec/logs/misp_alerts.json` via `misp_ingestor.sh`, matches rule `200505` in `local_rules.xml`, and dispatches formatted alerts to Telegram.
- The **AI Detection Engineering Agent** translates unstructured CTI advisories (PDF/TXT) into behavioral **Sigma** and **Wazuh 4.x XML** detection rules (`regla_<ID>_wazuh.xml` in `/var/ossec/etc/rules/`), validating every rule locally and via the Wazuh REST API with automatic rollback before activating detections on the manager.

```mermaid
flowchart LR
    subgraph TEAM["Team CTI Platform (MISP + Wazuh + Telegram)"]
        direction TB
        T1["9 OSINT / Dark Web / EASM Collectors (misp/opt/ingestor_*.py)"] --> T2["MISP Platform (Tagged Events)"]
        T2 --> T3["Middleware (misp_ingestor.sh + .misp_cache.txt)"]
        T3 --> T4["misp_alerts.json -> local_rules.xml (Rule 200505)"]
        T4 --> T5["Telegram Alert Bot (custom-telegram)"]
    end

    subgraph AGENT["My Core Contribution: AI Detection Engineering Agent (wazuh/AGENTE IA/)"]
        direction TB
        A1["CTI Report (PDF / TXT)"] --> A2["SHA-256 Dedup & Injection Sanitization"]
        A2 --> A3["Gemini Call 1: Structured Analysis (ANALYSIS_SCHEMA)"]
        A3 --> A4["MITRE ATT&CK + OS/Web Profile + Sigma YAML"]
        A4 --> A5["Gemini Call 2: Wazuh 4.x XML Rules"]
        A5 --> A6["Deterministic Sanitizer & 25-Check Linter (0 LLM Calls)"]
        A6 --> A7["Approval Gate (HITL Interactive / Conservative --auto)"]
        A7 --> A8["Wazuh REST API: PUT -> Pre-Restart Validation -> Restart -> Active Verification"]
        A8 -. "On PUT 1113 / Validation / Restart Failure" .-> A9["Automatic DELETE Rollback"]
    end

    A8 --> WAZUH["Shared Wazuh 4.x SIEM Manager (/var/ossec/etc/rules/)"]
    T4 --> WAZUH
```

---

## AI Detection Engineering Agent (`wazuh/AGENTE IA/`)

Full documentation is available in [`wazuh/AGENTE IA/README.md`](./wazuh/AGENTE%20IA/README.md). Key engineering highlights:

### AI Safety, LLM Hardening & Guardrails

- **Indirect Prompt Injection & Input Bounds:** Enforces `MAX_INPUT_BYTES` (20 MB), `MAX_CHARS` (30,000), and `_sanitizar_informe()` (strips literal `<INFORME>` / `</INFORME>` delimiter breakouts), while `ANALYSIS_SCHEMA` pins Call 1 outputs via Gemini `response_schema` JSON decoding at `temperature=0.1` with explicit HTTP timeouts (`GEMINI_TIMEOUT_SECONDS`).
- **Deterministic Sanitization & Schema Validation:** Parses XML via `defusedxml` (and explicitly blocks `<!DOCTYPE>` / `<!ENTITY>` declarations), repairs broken leaf-tag entities (`<!ENTITY`, `<script>`, `&`), applies context-aware IOC refanging (`hxxp`, `[.]`), validates Sigma YAML structure (`title`, `logsource`, `detection.condition`, banning `pass` values), and normalizes `rule id` attributes + `<if_matched_sid>` links regardless of attribute order.
- **25-Check Custom Linter (`0` LLM tokens):** Flags syntax/semantic issues across 19 rule groups before approval or auto-deployment (e.g., `PCRE` in `OS_Regex`, illegal `<field>`+`<regex>` combos, `frequency` without `if_matched_*` or `<same_source_ip />`, Sysmon 10–26 missing `_`, raw Sysmon fields, wrong MITRE techniques) and **security-blocks** `overwrite="yes"`, `level="0"`, and non-custom IDs `< 100000` to neutralize rule-suppression injection.
- **Fail-Closed & Rollback-Safe Deployment:** Defaults to strict TLS verification (`WAZUH_VERIFY_SSL=true`) and PID-aware fail-closed repo locking; executes `PUT /rules/files/{file}` -> `GET /manager/configuration/validation` -> `PUT /manager/restart` -> `GET /rules?rule_ids=...`, issuing automatic `DELETE` rollback on any failure to prevent broken XML "landmines" from taking down `wazuh-manager`.

### End-to-End Validation Artifacts

Sanitized reference CTI inputs, lint-clean Sigma/Wazuh rules, and expected Wazuh alert JSON schemas are archived in [`wazuh/AGENTE IA/examples/`](./wazuh/AGENTE%20IA/examples/) for offline verification:

| Threat Scenario | CTI Input & MITRE ATT&CK | Generated Rules | Expected Alert Schema |
| :--- | :--- | :--- | :--- |
| **OtterCookie Infostealer** (Windows / Sysmon) | [`cti_report.txt`](./wazuh/AGENTE%20IA/examples/ottercookie/cti_report.txt) (`T1059.007`, `T1059.001`, `T1555.003`, `T1547.001`) | [Sigma YAML](./wazuh/AGENTE%20IA/examples/ottercookie/sigma_rule.yml) · [Wazuh XML (`100101`–`100103`)](./wazuh/AGENTE%20IA/examples/ottercookie/wazuh_rules.xml) | [`expected_alert_schema.json`](./wazuh/AGENTE%20IA/examples/ottercookie/expected_alert_schema.json) (`rule.id: 100101`) |
| **SSH Brute-Force & Persistence** (Linux) | [`cti_report.txt`](./wazuh/AGENTE%20IA/examples/ssh_bruteforce/cti_report.txt) (`T1110.001`, `T1098.004`) | [Sigma YAML](./wazuh/AGENTE%20IA/examples/ssh_bruteforce/sigma_rule.yml) · [Wazuh XML (`100201`–`100203`)](./wazuh/AGENTE%20IA/examples/ssh_bruteforce/wazuh_rules.xml) | [`expected_alert_schema.json`](./wazuh/AGENTE%20IA/examples/ssh_bruteforce/expected_alert_schema.json) (`rule.id: 100202`) |

### Quickstart & Local Verification (Agent)

```bash
cd "wazuh/AGENTE IA"
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # Populate GEMINI_API_KEY and Wazuh API settings

# Interactive HITL mode (place PDF/TXT advisories in inputs/)
python3 agente.py

# Non-interactive batch/cron mode (blocks auto-upload on any critical lint issue)
python3 agente.py --auto

# Offline verification without API keys (lints example Wazuh XML & Sigma YAML)
python3 agente.py --lint-only examples/ottercookie/wazuh_rules.xml
python3 agente.py --validate-sigma examples/ottercookie/sigma_rule.yml

# Run automated unit tests & static linting
pip install -e ".[dev]"
ruff check .
pytest -v
```

---

## Team CTI Platform (`misp/` & `wazuh/plataformaCTI/`)

The broader team platform automates threat intelligence collection, correlation, and alerting for Spanish logistics entities:

### 1. MISP Threat Intelligence Collectors (`misp/opt/`)

Scheduled via [`misp/etc/cron.d/misp_tareas`](./misp/etc/cron.d/misp_tareas), the Python collectors read dynamic keyword lists (`empresas.txt`, `terminos.txt`, `actores.txt`, `amenazas.txt`, `fuentes.txt`, `sectores.txt`) rather than hardcoding targets:

- **Operational IoC Collectors:**
  - `ingestor_cert.py` — Certificate Transparency (`crt.sh`) subdomain monitoring with VirusTotal cross-checks.
  - `ingestor_shodan.py` — External Attack Surface Management (EASM) for exposed services and confirmed CVEs.
  - `ingestor_paste.py` — Dork-based monitoring of paste repositories for credential/data leaks.
  - `ingestor_onion.py` — Tor/Onion dark-web leak portal monitoring via local SOCKS5 proxy (`127.0.0.1:9050`).
  - `ingestor_otx.py` — AlienVault OTX pulses covering ransomware, DDoS, and leak campaigns.
  - `ingestor_ransomware.py` — `ransomware.live` monitoring for victim disclosures matching target organizations.
- **Tactical & Strategic Collectors:**
  - `ingestor_osint.py` — RSS/OSINT advisory feed aggregation.
  - `ingestor_incidentbuddy.py` — Threat actor TTP profiling mapped to MITRE ATT&CK.
  - `ingestor_eurepoc.py` — Local EuRepoC dataset ingestion (`eurepoc.xlsx`) for geopolitical/APT attribution.

### 2. Wazuh Integration, Alerting & OPSEC (`wazuh/plataformaCTI/`)

- **Middleware (`opt/misp_ingestor.sh`):** Polls MISP via cron (`etc/cron.d/cron_tareas`), deduplicates events against `/opt/.misp_cache.txt`, writes normalized JSON events to `/var/ossec/logs/misp_alerts.json`, and tags exported events `Telegram-Enviado` in MISP.
- **Wazuh Ingestion & Alerting:** `var/ossec/etc/ossec.conf` tails `misp_alerts.json`; `var/ossec/etc/rules/local_rules.xml` triggers critical rule `200505` (level 14) on `"integration": "proactive-misp"` and invokes `var/ossec/integrations/custom-telegram` (HTML-escaped Telegram Bot notifications).
- **OPSEC & Retention:** Secrets are stored outside Git in `/opt/.secrets.env` (`chmod 600`, `chown root:root`) using `.secrets.env.example` templates; `etc/logrotate.d/rotacion_logs` enforces daily compression and 30-day retention on `misp_alerts.json`.

---

## Repository Structure

```text
TFM2026/
├── .github/workflows/ci.yml                # Automated ruff + pytest + example validation CI
├── LICENSE                                 # MIT License
├── readme.md                               # Root overview (ownership, architecture, integration)
├── misp/                                   # [Team] MISP collectors, keyword lists & cron config
└── wazuh/
    ├── AGENTE IA/                          # [My Contribution] AI Detection Engineering Agent
    │   ├── agente.py                       # Main agent, sanitizer, 25-check linter & Wazuh API deployer
    │   ├── examples/                       # OtterCookie & SSH brute-force reference inputs/rules/schemas
    │   ├── tests/                          # Pytest unit suite (linter, sanitizers, Sigma, rollback)
    │   ├── pyproject.toml                  # Package metadata, pytest & ruff configuration
    │   ├── requirements.txt                # Pinned Python dependencies
    │   ├── .env.example                    # Environment variable template (fail-closed defaults)
    │   └── README.md                       # Detailed agent documentation
    └── plataformaCTI/                      # [Team] Wazuh MISP ingestor, Telegram integration & logrotate
```

---

## License

This project is licensed under the MIT License — see [`LICENSE`](./LICENSE).
