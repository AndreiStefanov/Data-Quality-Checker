Data Quality Checker (DQC) — v0.2Data Quality Checker (DQC) is a lightweight, self-hosted, zero-PII-at-rest database quality engine built in C# / .NET 10. It pushes validation rules directly down to your operational databases in read-only transactions, tracks issue regressions across runs using keyed HMAC-SHA256 fingerprints, and never stores raw customer cell values in its own state database.Originally started as a Microsoft Dynamics 365 Business Central tool, v0.2 marks the complete pivot to a general-purpose SQL data quality engine while retaining native identifier support for ERP/Business Central naming conventions (e.g., "CRONUS USA$Customer", "No.", "E-Mail").Key Capabilities (v0.2)Zero-PII-at-Rest State Store: DQC stores only aggregate counts, diagnostic codes, and keyed HMAC-SHA256 row fingerprints inside its embedded SQLite (WAL) database (App_Data/dqc.db). Raw failing cell values are never persisted.Automatic PII Primary Key Guard (PiiKeyGuard): Distinguishes safe surrogate keys (capped at N = 100 locators) from natural/PII primary keys (email, ssn, cif, phone, etc.), automatically downgrading sensitive PKs to EphemeralPredicateOnly mode so plaintext PII keys are never written to disk.Ephemeral Masked Live Preview: Inspect up to 50 failing rows on demand via read-through queries (5s timeout, Cache-Control: no-store). Values are masked by default (Unmask = false), and live preview can be globally disabled via Security:DisableLivePreview.SQL Pushdown Execution:Scalar Single-Pass Engine: Compiles multiple column checks per table into a single SELECT COUNT(*), COALESCE(SUM(CASE WHEN ...), 0) pass (NotNullOrEmptyRule).Relational / Aggregate Engine: Executes set-based checks such as UniqueColumnRule (GROUP BY ... HAVING COUNT(*) > 1 excluding NULLs).Read-Only & Snapshot Safe: Enforces SET TRANSACTION READ ONLY + REPEATABLE READ on PostgreSQL and SqliteOpenMode.ReadOnly + PRAGMA query_only = ON on SQLite.Dual-Mode Delivery: Run as a CI/CD CLI tool (0 / 1 / 2 exit codes) or as a Minimal HTTP API with built-in Scalar OpenAPI UI (/scalar/v1) and /healthz diagnostics.Hardened Single-Container Deployment: Runs as non-root user app (uid=1654), defaults to Production, requires zero external metadata database containers, and scrubs secrets/PII from logs and error responses.Supported Databases & RulesCategoryAvailable in v0.2Planned Next (v0.3+)Target DatabasesPostgreSQL (Npgsql 11, verified on PG 17), SQLiteSQL Server / Azure SQL (Microsoft.Data.SqlClient), MySQL (MySqlConnector)Validation RulesNotNullOrEmpty (Completeness), UniqueColumn (Uniqueness)ForeignKeyIntegrity, RegexMatch, Range (Min/Max), Freshness, Custom SQLConfigurationCLI flags & JSON API payloadsDeclarative dqc.yaml rule packs (including Business Central ERP pack)State StorageEmbedded SQLite (WAL mode, App_Data/dqc.db)Optional PostgreSQL metadata store for multi-node HAQuick StartPrerequisites.NET 10 LTS SDK (for local CLI/dev runs), orDocker / Docker Compose (for containerized API runs).1. Run with Docker Compose (Recommended for API Mode)Generate a strong HMAC secret (at least 16 bytes; required outside Development):cp .env.example .env
# Edit .env and set DQC_HMAC_SECRET to a random 32+ character secret
Start the container:docker compose up -d --build
Verify health and open the interactive API docs:Health Check: GET http://localhost:8080/healthz → {"status":"healthy","storage":"sqlite","journalMode":"wal"}Scalar OpenAPI UI: http://localhost:8080/scalar/v1Fail-Fast Security: If DQC_HMAC_SECRET is missing or shorter than 16 bytes in Production, the container exits immediately with code 1 before creating App_Data/dqc.db or running migrations.2. Run in CLI Mode (CI/CD & Local Scans)CLI mode executes scans directly without starting Kestrel. Target connection strings can be passed via --connection-env (environment variable names must start with DQC_TARGET_) or --connection.export DQC_HMAC_SECRET="replace-with-a-32-byte-random-production-secret"
export DQC_TARGET_PROD="Host=localhost;Port=5432;Database=appdb;Username=dqc_ro;Password=secret"

dotnet run --project "Data Quality Checker/Data Quality Checker.csproj" -- scan \
  --dialect postgres \
  --connection-env DQC_TARGET_PROD \
  --schema public \
  --table customers \
  --pk id \
  --not-null email,full_name \
  --unique tax_id
For tables whose primary key itself contains PII (e.g., email), add --pii-pk (or let PiiKeyGuard auto-detect it):dotnet run --project "Data Quality Checker/Data Quality Checker.csproj" -- scan \
  --dialect postgres \
  --connection-env DQC_TARGET_PROD \
  --table subscribers \
  --pk email \
  --pii-pk \
  --not-null status
CLI Exit CodesExit CodeMeaning0Scan completed — 0 data quality issues found1Scan completed — 1 or more data quality issues found2Usage error, invalid configuration, missing DQC_HMAC_SECRET, or runtime failure3. Run via HTTP APIStart the API locally (or via Docker):dotnet run --project "Data Quality Checker/Data Quality Checker.csproj"
Trigger a Scan (POST /api/v1/scans)Pass the target connection ephemerally via the X-Dqc-Target-Connection header or reference an allowlisted DQC_TARGET_* environment variable in the request body (connections are never persisted):curl -X POST http://localhost:8080/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-Dqc-Target-Connection: Host=localhost;Port=5432;Database=appdb;Username=dqc_ro;Password=secret" \
  -d '{
    "dialect": "PostgreSql",
    "schemaName": "public",
    "tableName": "customers",
    "primaryKeyColumn": "id",
    "isPrimaryKeyPii": false,
    "notNullColumns": ["email"],
    "uniqueColumns": ["tax_id"]
  }'
Ephemeral Masked Preview (POST /api/v1/runs/{runId}/issues/{issueId}/preview)Returns up to 50 live failing rows with Cache-Control: no-store and values masked by default:curl -X POST http://localhost:8080/api/v1/runs/<runId>/issues/<issueId>/preview \
  -H "Content-Type: application/json" \
  -H "X-Dqc-Target-Connection: Host=localhost;Port=5432;Database=appdb;Username=dqc_ro;Password=secret" \
  -d '{ "unmask": false }'
Network Security Note (v0.2): The HTTP API does not yet include built-in authentication or rate limiting. Bind it to 127.0.0.1 or deploy behind an internal network / reverse proxy with auth until API key / OIDC authentication lands in a future release.Configuration ReferenceSetting / Env VarDefaultDescriptionDQC_HMAC_SECRET(required outside Dev)Secret key (≥ 16 bytes) used for keyed HMAC-SHA256 row fingerprinting.DQC_TARGET_*(none)Allowlisted prefix for target database connection environment variables.ASPNETCORE_ENVIRONMENTProduction (Docker)Runtime environment (Production enforces fail-fast secret validation).ConnectionStrings__DefaultConnectionData Source=App_Data/dqc.dbPath to DQC's internal SQLite metadata database.Security__DisableLivePreviewfalseSet to true to disable /preview globally (403 Forbidden).Architecture OverviewData Quality Checker/
├── Program.cs                        # Dual-mode entry point (CLI scan router vs. Minimal API + Scalar)
├── Migrations/                       # EF Core SQLite schema migrations
└── src/
    ├── Presentation/
    │   ├── Cli/                      # CliScanCommand (argument parsing & 0/1/2 exit codes)
    │   └── Api/                      # ScanEndpoints (/api/v1/scans, /preview, /healthz)
    ├── Application/
    │   ├── Orchestration/            # ScanOrchestrator & run lifecycle state machine
    │   ├── Validation/               # ISqlDialect, ScalarBatchExecutor, RelationalRuleExecutor
    │   ├── Preview/                  # EphemeralReadThroughService & ValueMasker
    │   └── Security/                 # ConnectionStringResolver (DQC_TARGET_* allowlist)
    ├── Domain/
    │   ├── SystemEntities/           # ValidationConfiguration, ValidationRunIdentifier, FoundIssue, IssueLocator, Report
    │   ├── Enums/                    # DatabaseDialect, DiagnosticCode, IssueType, LocatorStrategy, Severity
    │   └── Security/                 # PiiKeyGuard & HmacFingerprinter
    └── Infrastructure/
        ├── Dialects/                 # AnsiSqlDialectBase, PostgresDialect, SqliteTargetDialect
        ├── Persistence/              # DqcDbContext, SQLite WAL interceptor & setup
        └── Logging/                  # Recursive Serilog secret & PII exception scrubbers
For a detailed deep dive with Mermaid sequence diagrams and function-level documentation, see docs/SYSTEM-GUIDE.md (if present in your workspace).Verification & Testingv0.2 is backed by 273 automated tests (0 warnings, 0 errors, 0 known NuGet CVEs), including:Live PostgreSQL 17 Integration Suite (Testcontainers.PostgreSql): Verifies BIGINT, UUID, VARCHAR(36), and TEXT PII PKs, = ANY(@PrimaryKeys) array binding, 25006 read-only enforcement, REPEATABLE READ snapshot isolation, 63-byte & Business Central identifiers ("CRONUS USA$Customer"), 42P01/42703 → 422 ProblemDetails mapping, and zero-PII dqc.db assertions.SQLite WAL Concurrency Test: Fires 15 simultaneous POST /api/v1/scans requests against a shared file-backed dqc.db with zero SQLITE_BUSY errors.Security & Zero-PII Regression Suite: Verifies PiiKeyGuard, ValueMasker, ConnectionStringResolver, SensitiveValueScrubber, CLI exit codes, and direct SQLite storage dumps.Run the full test suite locally (requires Docker Desktop running for the live PostgreSQL Testcontainers tests):dotnet build "Data Quality Checker.sln" -p:Platform=x64
dotnet test "Data Quality Checker.sln"
What's New in v0.2Platform Upgrade: Upgraded from .NET 8 to .NET 10 LTS with a lean 7-package runtime BOM and Scalar OpenAPI UI.General-Purpose Pivot: Replaced hardcoded Business Central canonical entities with a dynamic SQL pushdown engine (ISqlDialect, ScalarBatchExecutor, RelationalRuleExecutor) supporting PostgreSQL and SQLite.Zero-PII Redesign: Removed ActualValue, added keyed HMAC-SHA256 fingerprinting, PiiKeyGuard, ephemeral masked previews, DQC_TARGET_* env allowlisting, and recursive log/exception scrubbing.Embedded SQLite (WAL): Dropped the mandatory SQL Server metadata container in favor of a self-contained App_Data/dqc.db.Production Hardening: Passed a 20-finding security/logic audit, fixed live PostgreSQL 17 array binding (= ANY(@PrimaryKeys)), enforced non-root Docker execution (app), and aligned fail-fast DQC_HMAC_SECRET startup checks across CLI and API modes.LicenseThis project is licensed under the MIT License.