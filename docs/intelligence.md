# AEGIS v2.0 — Intelligence development

Phase 13 introduces a reusable, versioned 13-feature extraction contract. No model is trained or enabled yet. The v1.0 detection engines are unchanged.

## Collect baseline sessions

Use a fresh dedicated SQLite database for normal lab activity, with both VMs isolated. Do not mix controlled reconnaissance exercises or existing historical data into the baseline. From the project root:

```bash
mkdir -p data/ml
env -u DATABASE_URL DATABASE_PATH="$PWD/data/ml/baseline-01.db" bash start.sh
```

Generate ordinary, varied lab activity over multiple sessions: normal pings, normal HTTP requests to your own Ubuntu service, idle periods and routine work. Restart the sensors to create distinct session groups. Record session purpose and duration outside the dataset. Stop monitoring before exporting. Use distinct database paths for differently labelled recordings; never label a mixed session benign based solely on the absence of IDS alerts.

```bash
.venv/bin/python -m monitor.features --database data/ml/baseline-01.db --output data/ml/baseline-01.csv --label benign
```

The CSV contains 13 numeric features and four metadata columns (schema version, session ID, UTC window start, operator label). Metadata is not a training input. Raw packet payloads, literal IP addresses, rule matches and Snort decisions are excluded from the dataset. Only nonempty recorded 10-second Scapy windows are exported. First/last windows of each session and known dropped/late/invalid packet windows are excluded; unknown capture loss is still possible. Idle gaps are not represented. Window records are not independent samples.

Target an initial 200–500 usable benign windows across multiple sessions for exploratory analysis, not a claim of statistical adequacy. Keep later sessions separate for validation. Use explicit controlled_test labels only for separately recorded exercises. No automated lab traffic generator or ML-based blocking is introduced. Data remains local under the ignored data directory.

Next: EDA, group-aware splits and Isolation Forest. Public benchmark integration requires compatible feature extraction and domain-shift evaluation; no direct mixing with incompatible flow-level CSVs.
