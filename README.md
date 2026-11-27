# Data Quality Checker

A self-hosted, **zero-PII-at-rest** multi-database data quality engine and triage API/CLI built on **.NET 10 LTS** (`MIT` License).

Designed for SMB and mid-market engineering, BI, and operations teams to evaluate operational SQL tables for **Completeness** (`NotNullOrEmpty`) and **Uniqueness** (`UniqueColumn`) via SQL pushdown—without copying failing cell values or target database credentials into an external cloud or metadata store.

---

## Architecture Highlights

- **Split SQL Pushdown Engine (`ISqlDialect`):**
  - **Scalar Single-Pass Compiler (`IScalarRuleCompiler` / `ScalarBatchExecutor`):** Combines column completeness checks per table into one `COUNT(*) + COALESCE(SUM(CASE WHEN ...), 0)` pass inside a read-only transaction (`30s` timeout), harvesting bounded `LIMIT 100` sample keys only when `FailedCount > 0`.
  - **Relational / Aggregate Executor (`IRelationalRuleExecutor`):** Executes set-based checks (`GROUP BY ... HAVING COUNT(*) > 1` with `WHERE <col> IS NOT NULL` so `NULL`s are never flagged as duplicate keys).
  - **Implemented Target Dialects:** PostgreSQL (`Npgsql`, `SET TRANSACTION READ ONLY`) and SQLite (`Microsoft.Data.Sqlite`, `PRAGMA query_only = ON`). Identifier validation supports spaces and `$` (e.g., `"CRONUS USA$Customer"`) while rejecting quotes, control characters, `;`, `--`, and `/*`.
- **Zero-PII-at-Rest Issue Store (`PiiKeyGuard` + `HmacFingerprinter`):**
  - Never persists raw failing cell values (`ActualValue`) or target connection strings in its internal metadata DB.
  - Stores rule metrics, non-identifying `DiagnosticCode` enums, and keyed `HMAC-SHA256` row fingerprints.
  - Surrogate integer/UUID PK tables cap sample locators at `N = 100`; natural-key PII PK tables (`email`, `ssn`, `tax_id`, `phone`, `--pii-pk`, or non-surrogate strings) block plaintext PK storage automatically (`EphemeralPredicateOnly`).
- **Single-Container Embedded State Store & Scrubbed Logging:**
  - Uses Embedded SQLite in **WAL mode** (`App_Data/dqc.db`) with Serilog log/exception scrubbing for database secrets and SQL duplicate-key PII leaks.

---

## Quickstart

### 1. Docker Compose (Single Container)

```bash
cp .env.example .env
# Edit .env and set a random 32+ char DQC_HMAC_SECRET
docker compose up --build
```

The API listens on `http://localhost:8080` with state persisted in the `dqc_state` volume (`/app/App_Data/dqc.db`).

### 2. Local CLI Mode (`scan`)

Run headless validation gates from the repository root (exit code `0` = clean, `1` = issues found, `2` = error/invalid usage):

```bash
# Using a connection string from an environment variable (recommended)
export DQC_TARGET_PG="Host=localhost;Database=app;Username=dqc_reader;Password=***"

dotnet run --project "Data Quality Checker/Data Quality Checker.csproj" -- scan \
  --dialect postgres \
  --connection-env DQC_TARGET_PG \
  --schema public \
  --table customers \
  --pk id \
  --not-null email,full_name \
  --unique tax_id

# Natural-key PII primary key example (blocks plaintext PK storage)
dotnet run --project "Data Quality Checker/Data Quality Checker.csproj" -- scan \
  --dialect sqlite \
  --connection "Data Source=./sample.db" \
  --table subscribers \
  --pk email \
  --pii-pk \
  --not-null status
```

Supported flags: `--dialect <postgres|sqlite>`, `--connection <str>` or `--connection-env <VAR>`, `--table <name>`, `--pk <col>`, `--schema <name>`, `--pii-pk [true|false]`, `--not-null <cols>`, `--unique <cols>`, `--name <label>`, `--state-db <conn>`.

### 3. Local Web API & Scalar UI

```bash
export DQC_HMAC_SECRET="replace-with-a-32-byte-random-secret"
dotnet run --project "Data Quality Checker/Data Quality Checker.csproj"
```

- **Health & WAL check:** `GET /healthz` -> `{"status":"healthy","storage":"sqlite","journalMode":"wal"}`
- **Scalar API Reference UI:** `GET /scalar/v1` (OpenAPI spec at `/openapi/v1.json`)
- **Execute a Scan:** `POST /api/v1/scans`
  - Pass target connection ephemerally via header `X-Dqc-Target-Connection` or via `"connectionEnvVar": "MY_DB_CONN"` in the JSON body:

```json
{
  "name": "Customers Daily Check",
  "dialect": "PostgreSql",
  "connectionEnvVar": "DQC_TARGET_PG",
  "schemaName": "public",
  "tableName": "customers",
  "primaryKeyColumn": "id",
  "isPrimaryKeyPii": false,
  "notNullColumns": ["email"],
  "uniqueColumns": ["tax_id"]
}
```

- **Ephemeral Live Row Preview:** `POST /api/v1/runs/{runId}/issues/{issueId}/preview`
  - Runs a bounded (`LIMIT 50`, `5s` timeout) read-only query against the target DB in memory with `Cache-Control: no-store` and values masked by default (e.g., `a***@domain.com`).
  - Automatically dispatches `WHERE pk IN (...)` for `SurrogatePkSample` issues or predicate re-query for `EphemeralPredicateOnly` issues.
  - Set `"Security:DisableLivePreview": true` in `appsettings.json` to disable web row previews (`403 Forbidden`).

---

## Development & Tests

Requires the **.NET 10 SDK**:

```bash
dotnet test
```
