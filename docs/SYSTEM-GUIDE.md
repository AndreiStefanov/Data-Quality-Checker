# Data Quality Checker — Complete System & Developer Guide

This guide explains how **Data Quality Checker (DQC)** works from top to bottom across all 41 source files (`Program.cs` + `Data Quality Checker/src/`). Every class name, method signature, guardrail, and schema constraint below reflects the current `.NET 10` codebase after full remediation of `[AUD-001]`–`[AUD-020]`.

---

## 1. High-Level System Overview

### Layered Architecture (Clean Architecture, Pragmatically Lean)

DQC separates concerns into four layers inside `Data Quality Checker/src/`, anchored by the dual-mode entry point `Data Quality Checker/Program.cs`:

- **Presentation (`src/Presentation/`):** Thin entry adapters for the two execution modes:
  - **CLI Mode (`CliScanCommand`):** Invoked when the first argument is `scan`. Pre-validates arguments and `--state-db` before creating any database files, verifies `HmacFingerprinter` configuration before migrations, delegates to `ScanOrchestrator`, writes a zero-PII text summary to `Console.Out`, scrubs `stderr` messages, and exits with code `0` (clean), `1` (issues found), or `2` (usage/startup/runtime error) **without starting Kestrel**.
  - **HTTP API Mode (`ScanEndpoints` + `/healthz` + `/scalar/v1`):** Exposes Minimal API endpoints (`POST /api/v1/scans` and `POST /api/v1/runs/{runId}/issues/{issueId}/preview`), WAL-aware health checks (`/healthz`), OpenAPI metadata (`/openapi/v1.json`), and Scalar API UI (`/scalar/v1`), with no unused MVC controller scaffolding. Smoke request examples live in `Data Quality Checker/Data Quality Checker.http`.
- **Application (`src/Application/`):** Houses use-case orchestration (`ScanOrchestrator`), live read-through preview (`EphemeralReadThroughService`, `ValueMasker`), ephemeral target connection resolution (`ConnectionStringResolver`, `SecurityOptions`), SQL identifier validation (`SqlIdentifierValidator`), rule models (`ValidationRuleDefinitions`), and split SQL pushdown executors (`ScalarRuleCompiler`, `ScalarBatchExecutor`, `RelationalRuleExecutor`, `RuleIssueFactory`).
  - *Pragmatic V1.0 Shortcut:* To keep the vertical slice lean, `ScanOrchestrator` and `EphemeralReadThroughService` inject `DqcDbContext` directly from `Infrastructure.Persistence` instead of wrapping EF Core in repository interfaces.
- **Domain (`src/Domain/`):** Pure, framework-free C# types with zero database driver or ASP.NET Core dependencies: core `Enums` (including `DatabaseDialectJsonConverter`), internal `SystemEntities` (`ValidationConfiguration`, `ValidationRunIdentifier`, `FoundIssue`, `IssueLocator`, `Report`), and Zero-PII security primitives (`PiiKeyGuard`, `HmacFingerprinter`).
- **Infrastructure (`src/Infrastructure/`):** Concrete adapters and wiring:
  - **DI Wiring (`DependencyInjection/`):** Registers `SecurityOptions`, `HmacFingerprinter`, dialects, executors, orchestrator, and preview services.
  - **SQL Dialects (`Dialects/`):** `AnsiSqlDialectBase`, `PostgresDialect` (`Npgsql`), and `SqliteTargetDialect` (`Microsoft.Data.Sqlite` with read-only enforcement, internal state-DB self-read blocking, and `sqlite3_interrupt` query cancellation).
  - **Metadata Persistence (`Persistence/`):** `DqcDbContext` (EF Core + Embedded SQLite), `SqliteDatabaseSetup`, and `SqlitePragmaConnectionInterceptor` (WAL mode + foreign keys).
  - **Log Scrubbing (`Logging/`):** Recursive Serilog destructuring, enriching, and formatting pipeline (`SensitiveValueScrubber`, `PiiRedactingDestructuringPolicy`, `PiiRedactingLogEventEnricher`, `SanitizingTextFormatter`).

### Shared Engine Across CLI and API

Both CLI and HTTP modes run through `Program.cs`: they share the same DI container, EF Core SQLite migrations to `App_Data/dqc.db` (or CLI `--state-db`), Serilog scrubbing pipeline, and `ScanOrchestrator`. In CLI mode, `CliScanCommand.TryValidateArgs` and `HmacFingerprinter` validation run *before* `SqliteDatabaseSetup.EnsureDirectoryExists` and `MigrateAsync()` so invalid CLI usage or missing `DQC_HMAC_SECRET` fails cleanly with exit code `2` without creating stray SQLite files on disk.

### How the Zero-PII-at-Rest Design Works

DQC enforces three strict boundaries so sensitive customer data never lands in `App_Data/dqc.db` or stdout logs:
1. **No Raw Cell Values (`ActualValue` Does Not Exist):** Rules execute inside the target database via SQL pushdown (`SUM(CASE WHEN ...)` and `GROUP BY ... HAVING`). `FoundIssue` persists only row counts, `DiagnosticCode`, and rule metadata—never the failing cell text.
2. **No Target Credentials Stored & Strict Env Allowlist:** `ConnectionStringResolver` accepts target connection strings only ephemerally from the `X-Dqc-Target-Connection` HTTP header, CLI `--connection`, or an allowlisted environment variable (`DQC_TARGET_*` or `DQC_CONN_*`, rejecting simultaneous inline/header + explicit env var inputs). `ValidationConfiguration.SourceIdentifier` stores only a safe label (such as `"ephemeral-header"`, `"cli-inline"`, or `"env:DQC_TARGET_PG"`).
3. **Guarded Primary-Key Locators + Ephemeral Preview:** `PiiKeyGuard` allows up to `N = 100` plaintext PK samples **only** for canonical `Int64`/UUID surrogate keys (`SurrogatePkSample`), restricting 9+ digit integers (SSNs, phones, PESEL, Aadhaar, CNP, PAN) to explicit surrogate ID columns (`id`, `rowid`, `identity`). If a primary key is flagged as PII, matches a PII column name, contains `NULL` or any non-surrogate string in the sample or uninspected rows past the `100`-row cap (verified via SQL overflow probes), `PiiKeyGuard` strips all plaintext PKs (`SurrogatePkValue = null`), keeps only keyed `HMAC-SHA256` fingerprints for cross-run deduplication, and switches live inspection to bounded ephemeral predicate re-queries (`LIMIT 50`, `5s` timeout, masked by default, `Cache-Control: no-store`).

### System Component Diagram

```mermaid
flowchart TD
    subgraph Presentation["Presentation Layer"]
        Entry["Program.cs\nDual-Mode Boot & Routing"]
        CLI["CliScanCommand\nscan CLI Runner"]
        API["ScanEndpoints\nPOST /api/v1/scans & /preview"]
        Health["Minimal Endpoints\n/healthz, /openapi/v1.json, /scalar/v1"]
    end

    subgraph Application["Application Layer"]
        ConnRes["ConnectionStringResolver\nAllowlist: DQC_TARGET_*, DQC_CONN_*"]
        Opts["SecurityOptions\nDisableLivePreview & HmacSecret"]
        IdVal["SqlIdentifierValidator\nBC Chars Allowed, SQLi Blocked"]
        Orch["ScanOrchestrator\nShared Snapshot, Timeout & Lifecycle"]
        Compiler["ScalarRuleCompiler\nIScalarRuleCompiler"]
        ScalarExec["ScalarBatchExecutor\nIScalarBatchExecutor"]
        RelExec["RelationalRuleExecutor\nIRelationalRuleExecutor"]
        IssueFac["RuleIssueFactory\nBuilds FoundIssue + Locators"]
        PreviewSvc["EphemeralReadThroughService\nLIMIT 50 / 5s Live Preview"]
        Masker["ValueMasker\nDefault PII Masking"]
        DialectFac["SqlDialectFactory\nISqlDialectFactory"]
    end

    subgraph Domain["Domain Layer"]
        Guard["PiiKeyGuard\nN=100 Cap, SQL Probe & Downgrade"]
        Hmac["HmacFingerprinter\nLength-Prefixed HMAC-SHA256"]
        Entities["SystemEntities & Enums\nConfig, Run, FoundIssue, IssueLocator, Report"]
    end

    subgraph Infrastructure["Infrastructure Layer"]
        DI["ValidationServiceCollectionExtensions\nAddDqcValidationEngine"]
        PG["PostgresDialect\nNpgsql / RepeatableRead / 63-byte Check"]
        SQLiteTgt["SqliteTargetDialect\nReadOnly / No Self-Read / sqlite3_interrupt"]
        DbCtx["DqcDbContext\nSqliteDatabaseSetup & PragmaInterceptor"]
        LogPipe["Serilog Scrubbing Pipeline\nScrubber + Policy + Enricher + Formatter"]
    end

    TargetDB[("Target SQL Database\nPostgreSQL or SQLite\nRead-Only Access")]
    StateDB[("Internal State DB\nApp_Data/dqc.db\nSQLite WAL - Zero PII")]

    Entry --> DI
    Entry --> LogPipe
    Entry --> DbCtx
    Entry --> CLI
    Entry --> API
    Entry --> Health

    DI --> Opts
    DI --> Hmac

    CLI --> ConnRes
    CLI --> Orch
    API --> ConnRes
    API --> Orch
    API --> PreviewSvc
    Health --> DbCtx

    Orch --> IdVal
    Orch --> DialectFac
    Orch --> ScalarExec
    Orch --> RelExec
    Orch --> Hmac
    Orch --> DbCtx

    ScalarExec --> DialectFac
    ScalarExec --> Compiler
    ScalarExec --> IssueFac
    RelExec --> DialectFac
    RelExec --> IssueFac

    IssueFac --> Guard
    Guard --> Hmac
    IssueFac --> Entities

    PreviewSvc --> Opts
    PreviewSvc --> ConnRes
    PreviewSvc --> DbCtx
    PreviewSvc --> DialectFac
    PreviewSvc --> Masker
    Masker --> Guard

    DialectFac --> PG
    DialectFac --> SQLiteTgt
    PG --> TargetDB
    SQLiteTgt --> TargetDB
    DbCtx --> StateDB
```

---

## 2. End-to-End Process Flows

### Flow 1: App Startup, CLI Exit Code `2`, `--state-db`, & `/healthz`

```mermaid
flowchart TD
    Start["Process Starts: Program.cs(args)"] --> CheckMode{"args[0] == 'scan'\n(case-insensitive)?"}
    CheckMode -- "Yes (CLI Mode)" --> BootCli["CreateLogger\nMinLevel=Warning + SanitizingTextFormatter"]
    CheckMode -- "No (API Mode)" --> BootApi["CreateLogger\nMinLevel=Information + SanitizingTextFormatter"]

    BootCli --> PreValidate{"CliScanCommand.TryValidateArgs\n(parses flags + NormalizeStateDbConnectionString)"}
    PreValidate -- "Invalid args or --state-db" --> CliFailEarly["Write scrubbed error + UsageText to stderr\nReturn 2 (No App_Data/dqc.db created)"]
    PreValidate -- "Valid" --> BuilderCli["WebApplication.CreateBuilder([])\nEmpty args avoids --pii-pk config crash"]
    BootApi --> BuilderApi["WebApplication.CreateBuilder(args)"]

    BuilderCli --> InjectStateDb["Inject cliStateDbOverride into\nConnectionStrings:DefaultConnection &\nDqc:InternalStateConnectionString"]
    InjectStateDb --> WireSerilog["Host.UseSerilog\nPolicy + Enricher + SanitizingTextFormatter\n(MinLevel=Warning if CLI)"]
    BuilderApi --> WireSerilog

    WireSerilog --> WireDb["Register SqlitePragmaConnectionInterceptor\n& Lazy AddDbContext (DqcDbContext, UseSqlite)"]
    WireDb --> WireServices["ConfigureHttpJsonOptions(JsonStringEnumConverter)\n+ AddDqcValidationEngine(config, env)\n+ AddOpenApi"]
    WireServices --> BuildApp["app = builder.Build()"]

    BuildApp --> HmacCheck{"isCliScan?"}
    HmacCheck -- "Yes" --> VerifyHmac["Resolve HmacFingerprinter early\n(Fails before creating dqc.db if secret missing)"]
    VerifyHmac --> EnsureDir["SqliteDatabaseSetup.EnsureDirectoryExists\n(runtimeConnectionString)"]
    HmacCheck -- "No" --> EnsureDir

    EnsureDir --> Migrate["Scope: DqcDbContext.Database.MigrateAsync()\nTriggers SqlitePragmaConnectionInterceptor (WAL)"]

    Migrate --> Branch{"isCliScan?"}
    Branch -- "Yes" --> RunCli["CreateScope -> ScanOrchestrator\nCliScanCommand.ExecuteAsync(args[1..])"]
    RunCli --> ExitCli["Return Exit Code\n0=Clean | 1=Issues | 2=Error\n(Kestrel Never Starts)"]

    Branch -- "No" --> MapRoutes["MapOpenApi + MapScalarApiReference (/scalar/v1)\nMapGet /healthz + MapScanEndpoints (/api/v1/*)"]
    MapRoutes --> RunKestrel["await app.RunAsync() -> Return 0"]
```

**Step-by-Step Walkthrough:**
1. **Mode Detection & Bootstrap Logging (`Program.cs`):** Checks `args.Length > 0 && args[0].Equals("scan", StringComparison.OrdinalIgnoreCase)`. Immediately initializes `Log.Logger` with `SanitizingTextFormatter` (`Warning` minimum level in CLI mode to keep stdout clean for the report; `Information` in API mode).
2. **CLI Pre-Validation & `--state-db` Normalization (`Program.cs` & `CliScanCommand.TryValidateArgs`):** Before `WebApplication.CreateBuilder`, CLI mode validates all flags (`--dialect`, `--table`, `--pk`, `--connection` vs `--connection-env`, `--not-null`/`--unique`, `--state-db`) via `CliScanCommand.TryValidateArgs`. `NormalizeStateDbConnectionString` accepts either a plain file path (`temp/state.db` -> `Data Source=temp/state.db`) or a SQLite key-value connection string. Invalid CLI arguments write a scrubbed message + usage text to `Console.Error` and return **exit code `2`** without creating `App_Data/dqc.db`.
3. **Safe Builder Creation & `--state-db` Wiring (`Program.cs`):** In CLI mode, `WebApplication.CreateBuilder([])` avoids ASP.NET Core `CommandLineConfigurationProvider` choking on boolean flags like `--pii-pk`. If `--state-db` was provided, `builder.Configuration.AddInMemoryCollection` sets both `ConnectionStrings:DefaultConnection` and `Dqc:InternalStateConnectionString` so `SqliteTargetDialect` also protects custom state DB files from self-reads (`[AUD-007]`).
4. **Serilog, DI Registration, & Early HMAC Verification:**
   - `UseSerilog` wires `PiiRedactingDestructuringPolicy`, `PiiRedactingLogEventEnricher`, and `SanitizingTextFormatter`.
   - `AddDbContext<DqcDbContext>` resolves the SQLite connection string lazily and attaches `SqlitePragmaConnectionInterceptor`.
   - `ValidationServiceCollectionExtensions.AddDqcValidationEngine` binds `SecurityOptions`, registers `HmacFingerprinter` (reading `DQC_HMAC_SECRET`, then `Security:HmacSecret`, or falling back to a dev-only key strictly in `Development`—throwing `InvalidOperationException` outside `Development`), and registers dialects, executors, `ScanOrchestrator`, and `EphemeralReadThroughService`.
   - In CLI mode, `Program.cs` resolves `HmacFingerprinter` *before* `EnsureDirectoryExists` and `MigrateAsync()` so a missing production `DQC_HMAC_SECRET` returns exit code `2` cleanly with zero disk side effects (`[AUD-010]`).
5. **SQLite WAL Initialization, Migration, & `/healthz` (`Program.cs`):**
   - `SqliteDatabaseSetup.EnsureDirectoryExists` creates the parent folder for file-backed SQLite paths, and `db.Database.MigrateAsync()` runs EF migrations with `SqlitePragmaConnectionInterceptor` (`busy_timeout = 5000`, `journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`).
   - In API mode, `/healthz` (`[AUD-018]`) opens the connection via `await db.Database.OpenConnectionAsync(ct)` inside `try`/`finally { await db.Database.CloseConnectionAsync(); }` so `SqlitePragmaConnectionInterceptor` executes on the health-check connection, queries `PRAGMA journal_mode;`, returns `200 OK` when `journalMode == "wal"`, and returns `503 Service Unavailable` (`status: "unhealthy"`) if WAL is inactive or storage throws.
   - Any unhandled startup/runtime exception in CLI mode logs via Serilog, writes a scrubbed message via `CliScanCommand.BuildSafeErrorMessage(ex)` to `Console.Error`, and returns exit code `2` (API mode returns `1`). `catch (Exception ex) when (ex is not HostAbortedException)` preserves `dotnet ef` design-time tooling compatibility.

---

### Flow 2: Full Scan Execution Pipeline

```mermaid
sequenceDiagram
    participant Caller as CLI / HTTP Client
    participant Entry as CliScanCommand or ScanEndpoints
    participant Conn as ConnectionStringResolver
    participant Orch as ScanOrchestrator
    participant Db as DqcDbContext (SQLite WAL)
    participant Dial as ISqlDialect (PG / SQLite)
    participant Scalar as ScalarBatchExecutor
    participant Comp as ScalarRuleCompiler
    participant Rel as RelationalRuleExecutor
    participant Target as Target SQL DB (Read-Only)
    participant Factory as RuleIssueFactory + PiiKeyGuard

    Caller->>Entry: Invoke scan (--not-null / --unique or POST /api/v1/scans)
    Entry->>Conn: Resolve(headerOrInline, envVarName)
    Conn-->>Entry: ResolvedConnection(ConnectionString, SafeSourceIdentifier)
    Entry->>Orch: RunScanAsync(ScanExecutionRequest)

    Orch->>Dial: GetDialect + QuoteIdentifier(table, pk, schema, cols) + ValidateConnectionString
    Note over Orch,Db: Invalid dialect, >63B PG identifier, or bad conn string throws BEFORE touching dqc.db
    Orch->>Db: Reuse matching ValidationConfiguration or Add new + Add ValidationRunIdentifier (Running)

    Orch->>Dial: OpenReadOnlyConnectionAsync + BeginReadOnlyTransactionAsync (30s linked scanCt)
    Note over Dial,Target: 1 shared connection + snapshot tx (PG RepeatableRead / SQLite DEFERRED + sqlite3_interrupt)

    Orch->>Scalar: ExecuteAsync(target, scalarRules, fingerprinter, connection, transaction, scanCt)
    opt scalarRules.Count > 0
        Scalar->>Comp: Compile(dialect, schema, table, scalarRules)
        Comp->>Dial: BuildNotNullOrEmptyPredicate + BuildScalarBatchSelectSql
        Comp-->>Scalar: CompiledScalarBatch (1 single-pass SQL query)
        Scalar->>Target: SELECT COUNT(*) AS TotalRows, COALESCE(SUM(CASE WHEN ...), 0) ...
        Target-->>Scalar: Single aggregate row
        loop Each rule where FailedCount > 0
            Scalar->>Target: BuildSampleFailingPrimaryKeysSql (SELECT DISTINCT ... ORDER BY pk LIMIT 100)
            Target-->>Scalar: <= 100 raw PK strings
            opt SurrogatePkSample & (samplePks empty OR count < failedCount & all look surrogate)
                Scalar->>Target: BuildScalarNonSurrogatePkProbeSql (NULL or non-surrogate PK probe)
                Target-->>Scalar: probeHit (int?)
            end
            Scalar->>Factory: CreateIssue(..., hasUninspectedNonSurrogatePk) -> PiiKeyGuard.BuildBoundedLocators
            Factory-->>Scalar: FoundIssue + capped IssueLocators
        end
    end
    Scalar-->>Orch: RuleBatchResult(TotalRows, ScalarIssues)

    Orch->>Rel: ExecuteAsync(target, relationalRules, fingerprinter, connection, transaction, scanCt)
    opt relationalRules.Count > 0
        loop Each UniqueColumnRule
            Rel->>Target: BuildUniqueCountSql (WHERE col IS NOT NULL GROUP BY col HAVING COUNT(*) > 1)
            Target-->>Rel: TotalRows, FailedCount
            opt FailedCount > 0
                Rel->>Target: BuildUniqueSamplePrimaryKeysSql (ORDER BY col ASC LIMIT 100, DISTINCT pk)
                Target-->>Rel: <= 100 raw PK strings
                opt SurrogatePkSample & (samplePks empty OR count < failedCount & all look surrogate)
                    Rel->>Target: BuildUniqueNonSurrogatePkProbeSql (unbounded dup groups, NULL or non-surrogate probe)
                    Target-->>Rel: probeHit (int?)
                end
                Rel->>Factory: CreateIssue(..., hasUninspectedNonSurrogatePk) -> PiiKeyGuard.BuildBoundedLocators
                Factory-->>Rel: FoundIssue + capped IssueLocators
            end
        end
    end
    Rel-->>Orch: RuleBatchResult(TotalRows, RelationalIssues)

    Orch->>Db: Update Run (Completed, TotalRecords), Add FoundIssues + Report, SaveChangesAsync
    Note over Orch,Db: On catch: ChangeTracker.Clear(), ExecuteDeleteAsync(FoundIssues/Reports), ExecuteUpdateAsync(Failed)
    Orch-->>Entry: ScanRunSummary (Zero PII)
    Entry-->>Caller: Exit 0/1 + CLI Report OR HTTP 200 JSON (or 400/422/504 ProblemDetails)
```

**Step-by-Step Walkthrough:**
1. **Ingress & Ephemeral Connection Resolution:**
   - **CLI:** `CliScanCommand.ExecuteAsync` parses flags via `ParseArgs` (rejecting simultaneous `--connection` and `--connection-env`, accepting `--dialect` aliases and `--state-db`), then calls `ConnectionStringResolver.Resolve`.
   - **HTTP:** `ScanEndpoints` (`POST /api/v1/scans`) sets `Cache-Control: no-store, no-cache, max-age=0` and `Pragma: no-cache`, parses `RunScanHttpRequest` (supporting dialect aliases via `[property: JsonConverter(typeof(DatabaseDialectJsonConverter))]`), and resolves `X-Dqc-Target-Connection` or `request.ConnectionEnvVar` via `ConnectionStringResolver.Resolve` (rejecting both if passed simultaneously).
2. **Pre-Persistence Validation, Configuration Reuse, & Identifier Bounds (`ScanOrchestrator.RunScanAsync`):**
   - Resolves `dialect = dialectFactory.GetDialect(request.Dialect)` (throwing `NotSupportedException` for `SqlServer`/`MySql`).
   - Trims `TableName`, `PrimaryKeyColumn`, and `SchemaName` (`HmacFingerprinter.ResolveEffectiveSchema` defaults to `"main"` for SQLite, `"dbo"` for SQL Server, `"public"` otherwise).
   - `DeduplicateColumns` skips null/whitespace entries after `.Trim()`, validates via `SqlIdentifierValidator.ValidateIdentifier` (permitting Business Central `.`, `-`, `/`, `(`, `)` while blocking leading `.`, `..`, `--`, `/*`, `*/`, quotes, `;`, `\`), and deduplicates with `StringComparer.Ordinal` (preserving case-distinct PostgreSQL columns like `"email"` vs `"Email"`).
   - Calls `dialect.QuoteIdentifier(...)` on schema, table, PK, and every rule column (enforcing `PostgresDialect.MaxIdentifierByteLength = 63` UTF-8 bytes) and `dialect.ValidateConnectionString(request.ConnectionString)` **before** writing anything to `DqcDbContext` (`[AUD-015]`).
   - Enforces `Name <= 200` chars (rejecting oversized explicit names; capping default `schema.table` at `200`) and builds deterministic `<= 128`-char `RuleId`s via `BuildSafeRuleId` (`{prefix}:{col[..96]}#{sha256[..16]}` when `> 128`).
   - Queries `ValidationConfigurations` for an exact metadata match and reuses its `Id` when present, creating a new `ValidationRunIdentifier` (`Status = Running`).
3. **Single Shared Read-Only Connection, Snapshot Transaction, & `30s` Timeout (`[AUD-011]`, `[AUD-012]`):**
   - Creates `scanTimeoutCts` linked to `cancellationToken` with `dialect.DefaultCommandTimeoutSeconds` (`30s`).
   - Opens **one** read-only connection and **one** snapshot transaction shared across both `ScalarBatchExecutor` and `RelationalRuleExecutor`:
     - **PostgreSQL (`PostgresDialect`):** Caps both TCP `Timeout` and `CommandTimeout` at `30s`; uses `IsolationLevel.RepeatableRead` + `SET TRANSACTION READ ONLY;`.
     - **SQLite (`SqliteTargetDialect`):** Validates target path against DQC's own internal `dqc.db` (and configured `DefaultConnection`/`InternalStateConnectionString` + `-wal`/`-shm`/`-journal` sidecars) to prevent self-reads, forces `SqliteOpenMode.ReadOnly` + `PRAGMA query_only = ON`, qualifies tables as `"main"."table"` to prevent `TEMP` table shadowing (`[AUD-019]`), starts a `BEGIN DEFERRED` transaction, and wraps commands in `CancellableSqliteConnection`/`CancellableSqliteCommand` hooking `CancellationToken` to `SQLitePCL.raw.sqlite3_interrupt` (translating `SQLITE_INTERRUPT` error `9` to `OperationCanceledException`).
4. **Scalar & Relational Execution with `DISTINCT` Sampling & Non-Surrogate Probes (`[AUD-002]`, `[AUD-014]`):**
   - `ScalarBatchExecutor` compiles all scalar rules into one `SELECT COUNT(*) AS "TotalRows", COALESCE(SUM(CASE WHEN ...), 0) ...` query. `RelationalRuleExecutor` runs `BuildUniqueCountSql` (`WHERE col IS NOT NULL GROUP BY col HAVING COUNT(*) > 1`) per `UniqueColumnRule`.
   - When `FailedCount > 0`, sample queries select `DISTINCT` PKs with deterministic `ORDER BY` (`ORDER BY {quotedCol} ASC` inside `duplicate_groups`, `ORDER BY pk ASC` on outer sample, `LIMIT 100`).
   - If the initial strategy is `SurrogatePkSample` and either `samplePks.Count == 0` (meaning all failing rows have `NULL` PKs) or `samplePks.Count < failedCount` with all sampled PKs looking surrogate, the executor runs `BuildScalarNonSurrogatePkProbeSql` / `BuildUniqueNonSurrogatePkProbeSql` (matching `pk IS NULL OR <non-surrogate PK>`) and passes `hasUninspectedNonSurrogatePk` to `RuleIssueFactory.CreateIssue`.
5. **Clean Completion, Failure Isolation (`[AUD-009]`), & HTTP Mapping (`[AUD-015]`):**
   - On success, reconciles `totalRecords`, updates `run` to `Completed`, and persists `FoundIssues`, `IssueLocators`, and `Report`.
   - On **any** exception (cancellation during final `SaveChangesAsync`, `DbUpdateException`, executor failure, or scan timeout), `ScanOrchestrator`'s `catch` block immediately calls `dbContext.ChangeTracker.Clear()`, runs `ExecuteDeleteAsync(CancellationToken.None)` on `FoundIssues` and `Reports` for `run.Id`, and marks `ValidationRuns` (`Status = Failed`, `CompletedAt`, `TotalRecords = 0L`) via `ExecuteUpdateAsync(..., CancellationToken.None)`. If `scanTimeoutCts` expired while the caller's token did not, it throws `TimeoutException`.
   - `ScanEndpoints` maps `TimeoutException` -> `504 Gateway Timeout`, `DbException` -> `422 Unprocessable Entity`, and validation/connection errors -> `400 Bad Request` (all RFC 7807 `ProblemDetails`, scrubbed via `BuildSafeErrorDetail`, with `Cache-Control: no-store`).

---

### Flow 3: Zero-PII Guard & Fingerprinting Flow

```mermaid
flowchart TD
    Start["RuleIssueFactory.CreateIssue\ncalls PiiKeyGuard.BuildBoundedLocators"] --> Init["ResolveInitialStrategy\n(isPrimaryKeyPii, primaryKeyColumn)"]

    Init --> CheckFlag{"isPrimaryKeyPii == true\nOR IsPiiColumnName(pkCol)?"}
    CheckFlag -- "Yes" --> StratEphemeral["strategy = EphemeralPredicateOnly"]
    CheckFlag -- "No" --> StratSurrogate["strategy = SurrogatePkSample"]

    StratEphemeral --> Loop["For each rawPk in rawFailingPrimaryKeys"]
    StratSurrogate --> Loop

    Loop --> NullCheck{"rawPk is null?"}
    NullCheck -- "Yes" --> Loop
    NullCheck -- "No" --> ShapeCheck{"strategy == SurrogatePkSample AND\n!IsSafeSurrogatePkValue(rawPk, pkCol)?"}

    ShapeCheck -- "Yes (Runtime Anomaly!)" --> Downgrade["strategy = EphemeralPredicateOnly\nwasDowngradedAtRuntime = true\nScrub ALL existing locators:\nexisting.SurrogatePkValue = null"]
    ShapeCheck -- "No" --> CapCheck{"locators.Count >= 100?"}
    Downgrade --> CapCheck

    CapCheck -- "Yes (Skip adding,\nbut still inspect later rows!)" --> Loop
    CapCheck -- "No" --> Hash["HmacFingerprinter.ComputeRowFingerprint\nNormalize SQLite schema/table/pkCol to lowercase\nLength-prefixed UTF-8 segments -> HMACSHA256"]

    Hash --> Dedup{"seenFingerprints.Add(hmac)?"}
    Dedup -- "Duplicate" --> Loop
    Dedup -- "Unique" --> AddLoc["Add IssueLocator:\nRowFingerprintHmac = hmac\nSurrogatePkValue = (SurrogatePkSample ? rawPk : null)"]
    AddLoc --> Loop

    Loop -- "Done" --> OverflowCheck{"strategy == SurrogatePkSample AND\nhasUninspectedNonSurrogatePk?"}
    OverflowCheck -- "Yes (SQL Probe / NULL PK Hit!)" --> ScrubAll["strategy = EphemeralPredicateOnly\nwasDowngradedAtRuntime = true\nScrub ALL locators:\nexisting.SurrogatePkValue = null"]
    OverflowCheck -- "No" --> Return["Return GuardedLocatorBatch\n(EffectiveStrategy, Locators, WasDowngradedAtRuntime)"]
    ScrubAll --> Return
```

**Step-by-Step Walkthrough:**
1. **Initial Classification (`PiiKeyGuard.ResolveInitialStrategy`):** Immediately chooses `EphemeralPredicateOnly` if either `isPrimaryKeyPii` is explicitly `true` **or** `IsPiiColumnName(primaryKeyColumn)` returns `true`.
2. **Token-Safe Column-Name Heuristic (`IsPiiColumnName` + `TokenizeIdentifier`):**
   - Fails closed (`true`) on null, whitespace, or zero-token names.
   - Splits identifiers across punctuation/spaces, camelCase/PascalCase boundaries (`CustomerEmail` -> `customer`, `email`; `SSNCode` -> `ssn`, `code`), and letter/digit transitions (`email1` -> `email`, `1`).
   - Matches exact membership against **46 single PII tokens** (including `email`, `ssn`, `cif`, `cui`, `cnp`, `nif`, `vat`, `iban`, `phone`, `passport`, `username`, `pesel`, `nino`, `aadhaar`, `cpf`, `cnpj`, `curp`, `insee`, `dni`, `nie`, `bsn`, `ppsn`, `oib`, `egn`, `jmbg`, `itin`, `ein`, `utr`, `tfn`, `abn`) and **44 adjacent compound pairs** (such as `("e","mail")`, `("tax","id")`, `("vat","registration")`, `("fiscal","code")`, `("personal","id")`, `("person","code")`, `("citizen","id")`, `("social","security")`, `("credit","card")`). Surrogate names like `detail_id`, `position_id`, `order_id`, and `account_key` do not false-positive.
3. **Context-Aware Value-Shape Inspection & Overflow Probe (`IsSafeSurrogatePkValue(rawPk, pkCol)` + `BuildBoundedLocators`):**
   - Accepts **only** canonical `Int64` values via `IsCanonicalInt64` (`"0"`, or optional `'-'` followed by `[1-9][0-9]*` fitting `Int64`, rejecting leading zeros like `"0722123456"` or `"+40..."`) or canonical GUIDs (`"D"` or `"N"` format).
   - **9+ Digit Natural-Key Guard (`[AUD-002]`):** On the 2-argument `IsSafeSurrogatePkValue(rawPk, pkCol)`, canonical integers with `>= 9` digits (9-digit SSNs, 10-digit phones, 11-digit PESEL, 12-digit Aadhaar, 13-digit CNP, 16-digit PAN) are permitted **only** when `IsExplicitSurrogateIdColumn(pkCol)` is `true` (last token is `"id"`, `"rowid"`, or `"identity"`), downgrading ambiguous columns like `account_key` or `member_code` while still permitting large `order_id`/`id` surrogate keys.
   - **Uninspected Overflow Downgrade (`[AUD-002]`, `[AUD-014]`):** Even after `locators.Count` reaches `100`, the loop inspects remaining sampled keys, and if `hasUninspectedNonSurrogatePk` was flagged by the executor's SQL probe (or all failing rows had `NULL` PKs), `BuildBoundedLocators` downgrades the entire batch to `EphemeralPredicateOnly` and sets `SurrogatePkValue = null` across all buffered locators.
4. **Schema Unification & Collision-Resistant Fingerprinting (`HmacFingerprinter` — `[AUD-019]`):**
   - `HmacFingerprinter.ResolveEffectiveSchema(dialect, schemaName)` unifies schema defaults across `ScanOrchestrator`, `RuleIssueFactory`, and `SqliteTargetDialect` (`"main"` for SQLite including `"MAIN"`, `"dbo"` for SQL Server, `"public"` otherwise).
   - `ComputeRowFingerprint` normalizes `schemaName`, `tableName`, and `primaryKeyColumn` via `.Trim().ToLowerInvariant()` for SQLite (since SQLite table/column identifiers are case-insensitive, while keeping `rawPrimaryKeyValue` exact for case-sensitive `TEXT` PKs under `BINARY` collation) and preserves exact casing for PostgreSQL/SQL Server/MySQL. Each of the 5 segments is 4-byte big-endian length-prefixed before computing `HMACSHA256.HashData`.

---

### Flow 4: Ephemeral Masked Preview Flow

```mermaid
sequenceDiagram
    participant Client as HTTP Client
    participant EP as ScanEndpoints (/preview)
    participant Prev as EphemeralReadThroughService
    participant Opts as SecurityOptions
    participant Db as DqcDbContext (SQLite)
    participant Conn as ConnectionStringResolver
    participant Dial as ISqlDialect
    participant Target as Target SQL DB (Read-Only)
    participant Mask as ValueMasker

    Client->>EP: POST /api/v1/runs/{runId}/issues/{issueId}/preview
    EP->>EP: Set Cache-Control: no-store, no-cache, max-age=0 & Pragma: no-cache
    EP->>EP: BodyReader.ReadAsync -> AdvanceTo(Start) (supports chunked bodies)
    alt hasBodyBytes AND !HasJsonContentType
        EP-->>Client: 415 Unsupported Media Type
    else hasBodyBytes AND invalid JSON
        EP-->>Client: 400 Bad Request
    else Empty body OR valid JSON body
        EP->>Prev: PreviewAsync(IssuePreviewRequest)
        Prev->>Opts: Check DisableLivePreview
        alt DisableLivePreview == true
            Prev-->>EP: throw LivePreviewDisabledException
            EP-->>Client: 403 Forbidden (still with no-store)
        else Enabled
            Prev->>Db: Load FoundIssue (+Locators), ValidationRunIdentifier, ValidationConfiguration (AsNoTracking)
            Prev->>Conn: Resolve(headerConn, body.ConnectionEnvVar, config.SourceIdentifier)
            Conn-->>Prev: Ephemeral ConnectionString
            Note over Prev,Target: 5s linked previewCt wraps open, tx, PreparePreviewByPrimaryKeysAsync, and QueryAsync
            Prev->>Dial: OpenReadOnlyConnectionAsync + BeginReadOnlyTransactionAsync
            alt issue.LocatorStrategy == SurrogatePkSample
                Prev->>Dial: PreparePreviewByPrimaryKeysAsync(all <= 100 samplePks, limit=50, predicate/uniqueCol)
                Dial-->>Prev: Typed SQL + Parameters (re-applies failure predicate, LIMIT 50)
                Prev->>Target: Dapper QueryAsync (LIMIT 50, timeout 5s)
            else issue.LocatorStrategy == EphemeralPredicateOnly
                Prev->>Prev: BuildEphemeralPredicatePreviewSql (parse ruleType from RuleDefinitionJson)
                Prev->>Dial: BuildPreviewByScalarPredicateSql OR BuildPreviewUniqueDuplicatesSql
                Prev->>Target: Dapper QueryAsync (LIMIT 50, timeout 5s)
            end
            Target-->>Prev: <= 50 raw rows in memory
            Prev->>Mask: MaskRow(row, pkCol, effectiveIsPkPii, unmask) for each row
            Mask-->>Prev: Masked (or unmasked if requested) dictionaries
            Prev-->>EP: IssuePreviewResult
            EP-->>Client: 200 OK JSON (Cache-Control: no-store)
        end
    end
```

**Step-by-Step Walkthrough:**
1. **No-Cache Headers & Chunked Body Parsing (`ScanEndpoints.cs` — `[AUD-013]`):** Sets `Cache-Control: no-store, no-cache, max-age=0` and `Pragma: no-cache` immediately. Inspects actual incoming body bytes via `httpContext.Request.BodyReader.ReadAsync(ct)` + `AdvanceTo(readResult.Buffer.Start)` so both `Content-Length` and `Transfer-Encoding: chunked` (`ContentLength == null`) work cleanly; empty bodies succeed while non-empty non-JSON bodies return `415` and malformed JSON returns `400`.
2. **Global Kill Switch & Metadata Lookup (`EphemeralReadThroughService.PreviewAsync`):** Checks `SecurityOptions.DisableLivePreview` (`403 Forbidden` if enabled), loads `FoundIssue` (with `Locators`), `ValidationRunIdentifier`, and `ValidationConfiguration` via `AsNoTracking()`, and resolves the connection via `ConnectionStringResolver.Resolve` (`X-Dqc-Target-Connection` -> `body.ConnectionEnvVar` -> stored `"env:..."`).
3. **5s End-to-End Budget & Dialect-Typed, Predicate-Filtered Queries (`[AUD-004]`, `[AUD-012]`, `[AUD-014]`):**
   - Links a `5s` (`PreviewTimeoutSeconds`) `CancellationTokenSource` across `OpenReadOnlyConnectionAsync`, `BeginReadOnlyTransactionAsync`, `PreparePreviewByPrimaryKeysAsync`, and `QueryAsync`, translating budget expiration into `TimeoutException` (`504 Gateway Timeout`).
   - **Path A (`SurrogatePkSample`):** Sends all non-whitespace `SurrogatePkValue`s (`<= 100`) to `dialect.PreparePreviewByPrimaryKeysAsync` with `MaxPreviewRows = 50` plus `additionalFailurePredicateSql` (for `NotNullOrEmptyRule`) or `uniqueColumnName` (for `UniqueColumnRule`) so already-remediated rows are excluded before `LIMIT 50`!
     - `PostgresDialect` queries `pg_catalog` (`pg_attribute`/`pg_class`/`pg_namespace`/`pg_type` with domain base-type resolution) and binds `long[]` (`int2`/`int4`/`int8`), `decimal[]` (`numeric`), `Guid[]` (`uuid`), `string[]` (`text`/`varchar`/`bpchar`/`name`/`citext`—even for numeric `'1001'` or UUID strings!), or `CAST(pk AS TEXT) IN @PrimaryKeys` fallback.
     - `SqliteTargetDialect` keeps non-integer PKs (including lowercase `"D"` and 32-char `"N"` UUIDs) as `string[]` (preventing `Microsoft.Data.Sqlite`'s uppercase `"D"` `Guid` formatting mismatch), and for all-integer PKs inspects `PRAGMA "main".table_info(...)` to bind `string[]` for `TEXT`/`CHAR`/`CLOB`, `long[]` for `INT`, or `(pk IN @PrimaryKeysStrings OR pk IN @PrimaryKeysInts)` for typeless/`NUMERIC`/`BLOB` columns.
   - **Path B (`EphemeralPredicateOnly`):** `BuildEphemeralPredicatePreviewSql` parses `ruleType` from `FoundIssue.RuleDefinitionJson` and reconstructs dialect-safe SQL (`BuildPreviewByScalarPredicateSql` or `BuildPreviewUniqueDuplicatesSql`).
4. **In-Memory Masking (`ValueMasker.MaskRow` — `[AUD-001]`, `[AUD-005]`, `[AUD-006]`, `[AUD-017]`):**
   - Computes `effectiveIsPrimaryKeyPii = config.IsPrimaryKeyPii || issue.LocatorStrategy == LocatorStrategy.EphemeralPredicateOnly` so runtime-downgraded issues always mask their PK column (`[AUD-006]`).
   - Matches PK columns via `IsPrimaryKeyColumnMatch` (case-insensitive or PostgreSQL 63-UTF8-byte truncated prefix).
   - When `unmask == false`: `DBNull` -> `null`. Only verified surrogate PKs (`!effectiveIsPrimaryKeyPii`, `!PiiKeyGuard.IsPiiColumnName`, and `PiiKeyGuard.IsSafeSurrogatePkValue(val, primaryKeyColumn)` for `string`, integral types, or `Guid`) remain visible.
   - Non-PK integer columns (and any non-surrogate PK types like `bool`/`decimal`/`DateTime`) collapse to `"***"` in `MaskNonString` (`bool` remains visible only for non-PK columns).
   - `MaskString` applies email-style masking (`local[0] + "***@" + domain`) **only** when `IsSingleSyntacticEmail` validates zero whitespace, one `@` at `index > 0`, RFC-safe local part (`1..64`), and multi-label domain (`>= 2` labels, TLD `>= 2` ASCII letters); everything else with `@` (chat handles like `@secret_user_handle`, free text, multi-email lists, or invalid domains) falls back to general string masking (`<= 4` chars -> `"***"`, `> 4` chars -> `first + "***" + last2`).

---

### Flow 5: Log & Exception Scrubbing Pipeline

```mermaid
flowchart LR
    Call["Application / ASP.NET / EF Core\nLogs Event or Exception"] --> Destruct["Stage 1: PiiRedactingDestructuringPolicy\nTryDestructure(complex obj, dict, sequence)\nMasks sensitive props/keys -> [REDACTED]\nScrubs strings & recurses nested items"]
    Destruct --> Enrich["Stage 2: PiiRedactingLogEventEnricher\nEnrich(LogEvent)\nMasks sensitive keys & recursively scrubs\nScalar, Structure, Dictionary, Sequence"]
    Enrich --> Format["Stage 3: SanitizingTextFormatter\nFormat(LogEvent, TextWriter)\nScrubs RenderMessage() AND Exception.ToString()"]
    Format --> Console["Console Output\nZero Passwords, Tokens, or SQL Constraint PII"]

    API["ScanEndpoints & CliScanCommand\nBuildSafeErrorDetail / BuildSafeErrorMessage\nMasks conn-string parser errors & scrubs text"] --> Scrubber
    Scrubber["SensitiveValueScrubber\n(Shared Utility)\n- 21 SensitiveKeyFragments (strips -, ., _)\n- 5 GeneratedRegex patterns (100ms timeout)\n- ScrubCore fails closed on RegexMatchTimeoutException"] -.-> Destruct
    Scrubber -.-> Enrich
    Scrubber -.-> Format
```

**Step-by-Step Walkthrough:**
1. **Stage 1 — Recursive Object/Collection Destructuring (`PiiRedactingDestructuringPolicy.TryDestructure` — `[AUD-008]`):** Intercepts `{@Obj}` logging for complex objects, non-generic `IDictionary`, generic `IEnumerable<KeyValuePair<,>>`, and general `IEnumerable` sequences (skipping only primitives, enums, strings, `decimal`, dates/times, `Guid`, `Uri`, `MemberInfo`, `Delegate`). Redacts sensitive property/dictionary keys to `"[REDACTED]"`, scrubs string keys and values via `SensitiveValueScrubber.Scrub`, catches throwing getters as `"[UNREADABLE]"`, and recurses nested structures/elements via `propertyValueFactory`.
2. **Stage 2 — Recursive Property Enrichment (`PiiRedactingLogEventEnricher.Enrich` — `[AUD-008]`):** Snapshots `logEvent.Properties.Keys`, overwrites sensitive top-level keys with `"[REDACTED]"`, and recursively walks `ScalarValue` (strings), `StructureValue`, `DictionaryValue`, and `SequenceValue` via `ScrubPropertyValue`, replacing properties whenever any nested string or sensitive key changes.
3. **Stage 3 — Final Rendering, Exception Redaction, & API/CLI Error Scrubbing (`SanitizingTextFormatter`, `ScanEndpoints`, `CliScanCommand` — `[AUD-003]`, `[AUD-008]`):**
   - `SanitizingTextFormatter` scrubs both `logEvent.RenderMessage(...)` and `logEvent.Exception.ToString()` on both bootstrap and runtime console sinks.
   - `ScanEndpoints.BuildSafeErrorDetail` and `CliScanCommand.BuildSafeErrorMessage` replace `DbConnectionStringBuilder` / `Npgsql` / `Microsoft.Data.Sqlite` connection-string parser `ArgumentException`s with a constant safe message (`"The target database connection string is malformed or contains an unsupported option."`) and pass all other `400`/`403`/`404`/`422`/`504` HTTP error details and CLI `stderr` messages through `SensitiveValueScrubber.Scrub`.
4. **Regex & Property Rules (`SensitiveValueScrubber` — `[AUD-008]`):**
   - `IsSensitivePropertyName`: strips `-`, `.`, and `_`, then checks case-insensitively against 21 `SensitiveKeyFragments`.
   - `Scrub` / `ScrubCore`: runs 5 `[GeneratedRegex]` patterns (`100ms` timeout each) inside a fail-closed `try`/`catch (RegexMatchTimeoutException)` that returns `"[REDACTED]"` on timeout:
     1. Compound & simple key-value secrets (`Password=...`, `SslPassword=...`, `AccessToken=...`, `SECURITY__HMACSECRET=...`, unquoted values containing spaces up to `;`/newline/`$`, and quoted values)
     2. `Bearer` / `Basic` authorization headers (`>= 6` token chars)
     3. URI embedded credentials including password-only URIs (`postgres://user:pass@host` and `postgres://:pass@host` -> `postgres://[REDACTED]@host`)
     4. PostgreSQL constraint detail leaks (`Key (email)=(alice@acme.com)` -> `Key ([REDACTED])=([REDACTED])`)
     5. SQL Server duplicate key leaks (`The duplicate key value is (alice@acme.com)` -> `The duplicate key value is ([REDACTED])`)

---

## 3. Complete File & Function Reference

### Entry Point

#### `Program.cs` — [Data Quality Checker/Program.cs](../Data%20Quality%20Checker/Program.cs)
**Purpose:** Top-level dual-mode application entry point that configures scrubbed Serilog logging, Embedded SQLite (WAL) persistence, and the validation engine, then routes either to headless CLI execution (`scan`) or the ASP.NET Core HTTP server.

| Entry Point / Inline Handler | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| Top-level `Main(string[] args)` (returns `Task<int>`) | Detects `scan` mode (`isCliScan`); initializes bootstrap & host Serilog scrubbing; pre-validates CLI flags and `--state-db` via `CliScanCommand.TryValidateArgs` (returning `2` before any DB/host setup on failure); registers `DqcDbContext` + `SqlitePragmaConnectionInterceptor`, `AddDqcValidationEngine`, and `AddOpenApi` (no MVC controllers); verifies `HmacFingerprinter` early in CLI mode before `EnsureDirectoryExists`/`MigrateAsync()`; then executes `CliScanCommand.ExecuteAsync` or maps Minimal API endpoints and runs Kestrel. Returns `2` on any unhandled CLI exception (scrubbed to `stderr`) and swallows `HostAbortedException` for `dotnet ef` compatibility. | **Called By:** .NET runtime / `WebApplicationFactory<Program>`<br>**Calls:** `CliScanCommand.TryValidateArgs`, `ValidationServiceCollectionExtensions.AddDqcValidationEngine`, `SqliteDatabaseSetup.EnsureDirectoryExists`, `DqcDbContext.Database.MigrateAsync`, `CliScanCommand.ExecuteAsync`, `CliScanCommand.BuildSafeErrorMessage`, `ScanEndpoints.MapScanEndpoints` |
| `GET /healthz` inline endpoint (`HealthCheck`) | Opens the internal SQLite connection via `await db.Database.OpenConnectionAsync(ct)` (triggering `SqlitePragmaConnectionInterceptor`), queries `PRAGMA journal_mode;`, returns `200 OK` when `journalMode == "wal"`, or returns `503 Service Unavailable` (`status: "unhealthy"`) if WAL is inactive or storage throws. Always closes the connection in `finally`. | **Called By:** HTTP clients / health checks<br>**Calls:** `DqcDbContext.Database.OpenConnectionAsync`, `DqcDbContext.Database.CloseConnectionAsync` |
| `public partial class Program;` | Exposes the compiler-generated `Program` type publicly so `WebApplicationFactory<Program>` in `DataQualityChecker.Tests` can boot the app in-process. | **Called By:** Integration tests |

---

### Presentation Layer (`src/Presentation/`)

#### `ScanEndpoints` — [src/Presentation/Api/ScanEndpoints.cs](../Data%20Quality%20Checker/src/Presentation/Api/ScanEndpoints.cs)
**Purpose:** Registers the `/api/v1` Minimal API endpoints for executing scans and performing ephemeral masked row previews, translating domain/security/database exceptions into scrubbed RFC 7807 `ProblemDetails` (`400`, `403`, `404`, `415`, `422`, `504`). Also defines `RunScanHttpRequest` (with `[property: JsonConverter(typeof(DatabaseDialectJsonConverter))]` on `Dialect`) and `PreviewIssueHttpRequest`.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `MapScanEndpoints(this IEndpointRouteBuilder endpoints) -> IEndpointRouteBuilder` | Creates `/api/v1` route group (`WithTags("Scans")`) and maps:<br>• `POST /api/v1/scans` (`RunScan`): sets `no-store`/`no-cache` headers immediately, resolves target connection via `X-Dqc-Target-Connection` or `request.ConnectionEnvVar`, runs `ScanOrchestrator.RunScanAsync`, returns `200 OK` (`ScanRunSummary`), and maps `TimeoutException` -> `504`, `DbException` -> `422`, and validation/connection errors -> `400`.<br>• `POST /api/v1/runs/{runId:guid}/issues/{issueId:guid}/preview` (`PreviewIssue`): sets `no-store`/`no-cache` headers, inspects body bytes via `BodyReader.ReadAsync` + `AdvanceTo` (supporting chunked JSON bodies while returning `415` on non-JSON and `400` on invalid JSON), calls `EphemeralReadThroughService.PreviewAsync`, and maps `LivePreviewDisabledException` -> `403`, `IssueNotFoundException` -> `404`, `TimeoutException` -> `504`, `DbException` -> `422`, and input/connection errors -> `400`. | **Called By:** `Program.cs`<br>**Calls:** `ConnectionStringResolver.Resolve`, `ScanOrchestrator.RunScanAsync`, `EphemeralReadThroughService.PreviewAsync`, `BuildSafeErrorDetail` |
| `BuildSafeErrorDetail(Exception ex) -> string` *(private)* | Returns a fixed safe message for connection-string parser `ArgumentException`s (`IsConnectionStringParsingException`) so malformed connection strings never echo secrets; otherwise scrubs `ex.Message` via `SensitiveValueScrubber.Scrub`. | **Called By:** `MapScanEndpoints`<br>**Calls:** `IsConnectionStringParsingException`, `SensitiveValueScrubber.Scrub` |
| `IsConnectionStringParsingException(Exception ex) -> bool` *(private)* | Checks `TargetSite.DeclaringType` (`DbConnectionStringBuilder`, `Npgsql*`, `Microsoft.Data.Sqlite*`) and connection-string parser message markers. | **Called By:** `BuildSafeErrorDetail`<br>**Calls:** None |

#### `CliScanCommand` — [src/Presentation/Cli/CliScanCommand.cs](../Data%20Quality%20Checker/src/Presentation/Cli/CliScanCommand.cs)
**Purpose:** Implements the headless `scan` CLI subcommand, pre-validating flags and `--state-db`, running `ScanOrchestrator`, formatting a zero-PII console summary, scrubbing all `stderr` error messages, and returning CI/CD-friendly exit codes (`0` clean, `1` issues found, `2` usage/startup/runtime error).

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `ExecuteAsync(string[] args, ScanOrchestrator orchestrator, TextWriter output, TextWriter error, CancellationToken cancellationToken = default) -> Task<int>` | Parses CLI flags via `ParseArgs` (printing scrubbed error + usage & returning `2` on `ArgumentException`), resolves connection via `ConnectionStringResolver.Resolve(..., inlineLabel: "cli-inline")`, runs `orchestrator.RunScanAsync`, prints summary via `WriteSummaryAsync`, and returns `0` if `summary.IsClean` else `1` (or `2` with scrubbed message via `BuildSafeErrorMessage` on runtime failure). | **Called By:** `Program.cs`, `EndToEndVerticalSliceTests`, `CliAndStartupExitCodeTests`<br>**Calls:** `ParseArgs`, `ConnectionStringResolver.Resolve`, `ScanOrchestrator.RunScanAsync`, `WriteSummaryAsync`, `BuildSafeErrorMessage` |
| `NormalizeStateDbConnectionString(string rawStateDb) -> string` | Rejects blank `--state-db`; if `rawStateDb` contains `'='`, validates with `SqliteConnectionStringBuilder`; otherwise treats it as a plain SQLite file path and builds `Data Source=<path>`. | **Called By:** `ParseArgs`, `CliAndStartupExitCodeTests`<br>**Calls:** `SqliteConnectionStringBuilder` |
| `TryValidateArgs(string[] args, out string? normalizedStateDbConnStr, out string? errorMessage) -> bool` | Runs `ParseArgs` pre-flight before `WebApplication.CreateBuilder`, returning the normalized `--state-db` connection string or a scrubbed `errorMessage` on failure. | **Called By:** `Program.cs`, `ExtractStateDbOverride`, `CliAndStartupExitCodeTests`<br>**Calls:** `ParseArgs`, `BuildSafeErrorMessage` |
| `ExtractStateDbOverride(string[] args) -> string?` | Convenience wrapper over `TryValidateArgs` returning the normalized `--state-db` connection string if valid, or `null`. | **Called By:** Tests / callers<br>**Calls:** `TryValidateArgs` |
| `BuildSafeErrorMessage(Exception ex) -> string` *(internal)* | Replaces connection-string parser `ArgumentException`s with a constant safe message and scrubs all other error messages via `SensitiveValueScrubber.Scrub`. | **Called By:** `Program.cs`, `ExecuteAsync`, `TryValidateArgs`<br>**Calls:** `IsConnectionStringParsingException`, `SensitiveValueScrubber.Scrub` |
| `ParseArgs`, `RequireNextValue`, `ParseDialect`, `AddCsvColumns`, `WriteSummaryAsync` *(private)* | Parses CLI flags (`--dialect` aliases, `--connection` XOR `--connection-env`, `--schema`, `--table`, `--pk`, `--name`, `--state-db`, `--pii-pk`, `--not-null`, `--unique`), rejecting simultaneous `--connection` + `--connection-env` and formatting zero-PII stdout summaries. | **Called By:** `ExecuteAsync`, `TryValidateArgs`<br>**Calls:** `NormalizeStateDbConnectionString` |

---

### Application Layer (`src/Application/`)

#### `ScanOrchestrator` — [src/Application/Orchestration/ScanOrchestrator.cs](../Data%20Quality%20Checker/src/Application/Orchestration/ScanOrchestrator.cs)
**Purpose:** Central use-case coordinator that validates target metadata and connection strings prior to persistence, reuses identical `ValidationConfiguration` rows, shares one read-only connection + snapshot transaction across scalar and relational executors under a `30s` timeout, and guarantees failed runs never retain partial child rows or stay stuck in `Running`. Also defines `ScanExecutionRequest`, `ScanRunSummary`, and `ScanIssueSummary`.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `ScanOrchestrator(DqcDbContext dbContext, ISqlDialectFactory dialectFactory, IScalarBatchExecutor scalarExecutor, IRelationalRuleExecutor relationalExecutor, HmacFingerprinter fingerprinter)` | Primary constructor injecting EF metadata context, dialect factory, split executors, and HMAC fingerprinter. | **Called By:** DI (`Program.cs`), tests |
| `RunScanAsync(ScanExecutionRequest request, CancellationToken cancellationToken = default) -> Task<ScanRunSummary>` | Resolves `dialect`; trims and validates table, PK, schema (`HmacFingerprinter.ResolveEffectiveSchema`), and case-sensitively deduplicated columns; calls `dialect.QuoteIdentifier` (enforcing PostgreSQL 63-byte limits) and `dialect.ValidateConnectionString` **before** touching SQLite; validates `Name <= 200` and generates `<= 128`-char `RuleId`s via `BuildSafeRuleId`; reuses matching `ValidationConfiguration` or inserts a new one + `ValidationRunIdentifier` (`Running`); links a `DefaultCommandTimeoutSeconds` (`30s`) `CancellationTokenSource`; opens **one** shared connection and read-only transaction passed to both 6-arg executors; persists `FoundIssues`, `IssueLocators`, `Report`, and `Completed` status. On any failure, clears `ChangeTracker`, deletes partial `FoundIssues`/`Reports` for `run.Id`, updates `ValidationRuns` to `Failed` via `ExecuteUpdateAsync(CancellationToken.None)`, and converts scan-timeout `OperationCanceledException` to `TimeoutException`. | **Called By:** `CliScanCommand.ExecuteAsync`, `ScanEndpoints` (`POST /api/v1/scans`), tests<br>**Calls:** `ISqlDialectFactory.GetDialect`, `SqlIdentifierValidator.ValidateIdentifier`, `HmacFingerprinter.ResolveEffectiveSchema`, `ISqlDialect.QuoteIdentifier`, `ISqlDialect.ValidateConnectionString`, `ResolveConfigurationName`, `BuildSafeRuleId`, `ISqlDialect.OpenReadOnlyConnectionAsync`, `ISqlDialect.BeginReadOnlyTransactionAsync`, `IScalarBatchExecutor.ExecuteAsync`, `IRelationalRuleExecutor.ExecuteAsync`, `DqcDbContext` |
| `ResolveConfigurationName(string? requestedName, string effectiveSchema, string safeTable, string paramName) -> string` *(private)* | Throws `ArgumentException` if explicit trimmed `requestedName` exceeds `200` chars; otherwise builds default `"{effectiveSchema}.{safeTable}"` capped at `200` chars. | **Called By:** `RunScanAsync`<br>**Calls:** None |
| `BuildSafeRuleId(string prefix, string column) -> string` *(private)* | Returns `"{prefix}:{column}"` if `<= 128` chars; otherwise returns deterministic `"{prefix}:{column[..96]}#{sha256[..16]}"` (`<= 122` chars). | **Called By:** `RunScanAsync`<br>**Calls:** `SHA256.HashData`, `Convert.ToHexStringLower` |
| `DeduplicateColumns(IReadOnlyList<string>? columns) -> IReadOnlyList<string>` *(private)* | Skips null/whitespace items, trims each column name, validates via `SqlIdentifierValidator.ValidateIdentifier`, and deduplicates case-sensitively with `StringComparer.Ordinal`. | **Called By:** `RunScanAsync`<br>**Calls:** `SqlIdentifierValidator.ValidateIdentifier` |

#### `EphemeralReadThroughService` — [src/Application/Preview/EphemeralReadThroughService.cs](../Data%20Quality%20Checker/src/Application/Preview/EphemeralReadThroughService.cs)
**Purpose:** Executes bounded (`MaxPreviewRows = 50`, `PreviewTimeoutSeconds = 5`), read-only live row previews directly against the target DB in memory, re-applying predicates on `SurrogatePkSample` so remediated rows are excluded and masking PKs on runtime-downgraded issues. Also defines `IssuePreviewRequest`, `IssuePreviewResult`, `LivePreviewDisabledException`, and `IssueNotFoundException`.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `PreviewAsync(IssuePreviewRequest request, CancellationToken cancellationToken = default) -> Task<IssuePreviewResult>` | Checks `SecurityOptions.DisableLivePreview` (`LivePreviewDisabledException` -> `403`); loads `FoundIssue` (+`Locators`), `ValidationRunIdentifier`, and `ValidationConfiguration` (`AsNoTracking`); resolves ephemeral connection; links a `5s` (`PreviewTimeoutSeconds`) `CancellationTokenSource` across open, transaction, `PreparePreviewByPrimaryKeysAsync`, and `QueryAsync` (throwing `TimeoutException` on expiry); for `SurrogatePkSample`, passes all non-whitespace `SurrogatePkValue`s (`<= 100`) plus `NotNullOrEmptyRule` predicate or `UniqueColumnRule` column to `PreparePreviewByPrimaryKeysAsync`; for `EphemeralPredicateOnly`, builds SQL via `BuildEphemeralPredicatePreviewSql`; masks rows via `ValueMasker.MaskRow` with `effectiveIsPrimaryKeyPii = config.IsPrimaryKeyPii || issue.LocatorStrategy == LocatorStrategy.EphemeralPredicateOnly`. | **Called By:** `ScanEndpoints` (`/preview`), tests<br>**Calls:** `DqcDbContext`, `ConnectionStringResolver.Resolve`, `ISqlDialectFactory.GetDialect`, `ISqlDialect.OpenReadOnlyConnectionAsync`, `ISqlDialect.BeginReadOnlyTransactionAsync`, `ISqlDialect.PreparePreviewByPrimaryKeysAsync`, `BuildEphemeralPredicatePreviewSql`, `ValueMasker.MaskRow` |
| `BuildEphemeralPredicatePreviewSql(ISqlDialect dialect, string schemaName, string primaryKeyColumn, FoundIssue issue) -> string` *(private)* | Parses `ruleType` from `issue.RuleDefinitionJson` via `ResolveRuleType` and reconstructs dialect-specific preview SQL (`BuildPreviewByScalarPredicateSql` or `BuildPreviewUniqueDuplicatesSql`). | **Called By:** `PreviewAsync`<br>**Calls:** `ResolveRuleType`, `ISqlDialect.BuildNotNullOrEmptyPredicate`, `ISqlDialect.BuildPreviewByScalarPredicateSql`, `ISqlDialect.BuildPreviewUniqueDuplicatesSql` |
| `ResolveRuleType(FoundIssue issue) -> string?` *(private)* | Extracts `"ruleType"` from `issue.RuleDefinitionJson`. | **Called By:** `PreviewAsync`, `BuildEphemeralPredicatePreviewSql`<br>**Calls:** `JsonDocument.Parse` |

#### `ValueMasker` — [src/Application/Preview/ValueMasker.cs](../Data%20Quality%20Checker/src/Application/Preview/ValueMasker.cs)
**Purpose:** Applies default PII redaction to live preview rows so stewards can diagnose issues without exposing raw sensitive strings or natural-key integers unless unmasking is explicitly requested.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `MaskRow(IDictionary<string, object> rawRow, string primaryKeyColumn, bool isPrimaryKeyPii, bool unmask) -> IReadOnlyDictionary<string, object?>` | Converts `DBNull` to `null`. When `unmask == true` or `null`, passes through. Otherwise identifies the PK column via `IsPrimaryKeyColumnMatch` (including 63-byte PostgreSQL truncation) and keeps a PK value visible **only** when `!isPrimaryKeyPii && !PiiKeyGuard.IsPiiColumnName(primaryKeyColumn) && !PiiKeyGuard.IsPiiColumnName(column)` and `PiiKeyGuard.IsSafeSurrogatePkValue(..., primaryKeyColumn)` passes for `string`, integral types, or `Guid` (other PK types mask to `"***"`). Masks all other strings via `MaskString` and non-strings via `MaskNonString`. | **Called By:** `EphemeralReadThroughService.PreviewAsync`, `ValueMaskerTests`<br>**Calls:** `IsPrimaryKeyColumnMatch`, `PiiKeyGuard.IsPiiColumnName`, `PiiKeyGuard.IsSafeSurrogatePkValue`, `MaskString`, `MaskNonString` |
| `MaskString(string value) -> string` | Preserves `""`, converts whitespace-only strings to `"[WHITESPACE]"`, masks **only** single syntactic emails (`IsSingleSyntacticEmail`: zero whitespace, single `@` at `> 0`, valid local part and >= 2-label domain with >= 2-letter TLD) as `local[0] + "***@" + domain`, masks strings `<= 4` chars as `"***"`, and longer strings as `first + "***" + last2`. | **Called By:** `MaskRow`, `ValueMaskerTests`<br>**Calls:** `IsSingleSyntacticEmail` |
| `IsPrimaryKeyColumnMatch(string column, string primaryKeyColumn) -> bool` *(internal)* | Matches `OrdinalIgnoreCase` or PostgreSQL's 63-UTF8-byte truncated prefix when `primaryKeyColumn` exceeds 63 UTF-8 bytes and `column` is 63 UTF-8 bytes. | **Called By:** `MaskRow`, tests<br>**Calls:** `Encoding.UTF8.GetByteCount` |
| `MaskNonString(object value) -> object` *(private)* | Preserves `bool` for non-PK columns; masks **all** integers (`sbyte`..`ulong`), decimals, dates, blobs, and other non-string types to `"***"`. | **Called By:** `MaskRow`<br>**Calls:** None |

#### `ConnectionStringResolver` — [src/Application/Security/ConnectionStringResolver.cs](../Data%20Quality%20Checker/src/Application/Security/ConnectionStringResolver.cs)
**Purpose:** Resolves ephemeral target DB connection strings from inline/header inputs or strictly allowlisted environment variables (`DQC_TARGET_*`, `DQC_CONN_*`), rejecting dual connection inputs and ensuring raw credentials are never persisted in SQLite. Also defines `ResolvedConnection` and `MissingTargetConnectionException`.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `Resolve(string? inlineOrHeaderConnection, string? explicitEnvVarName, string? storedSourceIdentifier = null, string inlineLabel = "ephemeral-header") -> ResolvedConnection` | Rejects simultaneous `inlineOrHeaderConnection` and `explicitEnvVarName` (`ArgumentException`); otherwise resolves in precedence (1) `inlineOrHeaderConnection` -> `(value, inlineLabel)`, (2) `explicitEnvVarName`, (3) `storedSourceIdentifier` prefixed with `"env:"`. Enforces `IsAllowedTargetEnvVar` **before** calling `Environment.GetEnvironmentVariable`, throwing `InvalidOperationException` with a sanitized/truncated (`<= 64` chars) name if disallowed, or `MissingTargetConnectionException` if unset/empty. | **Called By:** `ScanEndpoints`, `CliScanCommand.ExecuteAsync`, `EphemeralReadThroughService.PreviewAsync`, tests<br>**Calls:** `IsAllowedTargetEnvVar`, `SanitizeEnvVarNameForError`, `Environment.GetEnvironmentVariable` |
| `IsAllowedTargetEnvVar(string? envVarName) -> bool` | Requires non-whitespace ASCII `[A-Za-z0-9_]` characters starting (case-insensitively) with `"DQC_TARGET_"` or `"DQC_CONN_"` and at least 1 trailing character. | **Called By:** `Resolve`, `ConnectionStringResolverTests`<br>**Calls:** None |

#### `SecurityOptions` — [src/Application/Security/SecurityOptions.cs](../Data%20Quality%20Checker/src/Application/Security/SecurityOptions.cs)
**Purpose:** Strongly-typed configuration options bound to the `"Security"` section (`DisableLivePreview` kill switch and optional `HmacSecret` fallback).

#### `SqlIdentifierValidator` — [src/Application/Validation/SqlIdentifierValidator.cs](../Data%20Quality%20Checker/src/Application/Validation/SqlIdentifierValidator.cs)
**Purpose:** Defends all dynamically constructed SQL queries against SQL injection while permitting real-world ERP/Business Central identifiers (`spaces`, `$`, `.`, `-`, `/`, `(`, `)`).

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `ValidateIdentifier(string? identifier, string paramName) -> string` | Rejects null/whitespace, leading/trailing whitespace, leading `'.'`, length `> 128` (`MaxIdentifierLength`), forbidden sequences (`--`, `/*`, `*/`, `..`), control chars, quotes/delimiters (`'`, `"`, `` ` ``, `[`, `]`, `;`, `\`), and characters outside `char.IsLetterOrDigit(ch) || ch is '_' or ' ' or '$' or '.' or '-' or '/' or '(' or ')'`. | **Called By:** `AnsiSqlDialectBase.QuoteIdentifier`, `PostgresDialect.QuoteIdentifier`, `ScanOrchestrator`<br>**Calls:** None |
| `ValidateAlias(string? alias, string paramName) -> string` | Enforces strict ASCII identifier rules (`[A-Za-z_][A-Za-z0-9_]*`) for compiler-generated result aliases such as `Rule_0_Fail`. | **Called By:** `AnsiSqlDialectBase.BuildScalarBatchSelectSql`<br>**Calls:** None |

#### `ISqlDialect` — [src/Application/Validation/ISqlDialect.cs](../Data%20Quality%20Checker/src/Application/Validation/ISqlDialect.cs)
**Purpose:** Abstraction separating rule compilation and execution from database-specific SQL syntax, identifier quoting, connection validation, typed preview preparation, read-only sessions, and timeouts. Also defines `CompiledScalarCheck(RuleId, ResultAlias, FailurePredicateSql)`.

| Interface Member | Contract | Implemented By |
| :--- | :--- | :--- |
| `Dialect`, `DefaultCommandTimeoutSeconds` | Identifies the `DatabaseDialect` and default query timeout (`30s`). | `AnsiSqlDialectBase`, `PostgresDialect`, `SqliteTargetDialect` |
| `QuoteIdentifier`, `ValidateConnectionString`, `FormatTableName`, `BuildNotNullOrEmptyPredicate` | Validates/quotes identifiers (including 63-byte PG limit), validates connection strings pre-persistence, qualifies table names per engine, and builds null/whitespace predicates. | `AnsiSqlDialectBase`, `PostgresDialect`, `SqliteTargetDialect` |
| `BuildScalarBatchSelectSql`, `BuildSampleFailingPrimaryKeysSql`, `BuildScalarNonSurrogatePkProbeSql` | Builds single-pass `COUNT(*)` + `COALESCE(SUM(...), 0)` query, `DISTINCT` bounded `LIMIT @Limit` PK harvest query, and uninspected `NULL`/non-surrogate PK probe query. | `AnsiSqlDialectBase`, `PostgresDialect`, `SqliteTargetDialect` |
| `BuildUniqueCountSql`, `BuildUniqueSamplePrimaryKeysSql`, `BuildUniqueNonSurrogatePkProbeSql` | Builds `GROUP BY ... HAVING COUNT(*) > 1` count CTE, deterministic `DISTINCT` duplicate PK harvest query, and unbounded duplicate-group `NULL`/non-surrogate PK probe query. | `AnsiSqlDialectBase`, `PostgresDialect`, `SqliteTargetDialect` |
| `BuildPreviewByPrimaryKeysSql`, `PreparePreviewByPrimaryKeysAsync`, `BuildPreviewByScalarPredicateSql`, `BuildPreviewUniqueDuplicatesSql` | Builds dialect-typed, predicate-filtered `LIMIT @Limit` live preview queries for both `SurrogatePkSample` and `EphemeralPredicateOnly` paths. | `AnsiSqlDialectBase`, `PostgresDialect`, `SqliteTargetDialect` |
| `OpenReadOnlyConnectionAsync`, `BeginReadOnlyTransactionAsync` | Opens engine-specific read-only connections and starts read-only snapshot transactions. | `PostgresDialect`, `SqliteTargetDialect` |

#### `ISqlDialectFactory` & `SqlDialectFactory` — [src/Application/Validation/ISqlDialectFactory.cs](../Data%20Quality%20Checker/src/Application/Validation/ISqlDialectFactory.cs)
**Purpose:** Indexes DI-registered `ISqlDialect` instances by `DatabaseDialect` and resolves the matching implementation at runtime (`GetDialect(DatabaseDialect)` throws `NotSupportedException` for `SqlServer` and `MySql`).

#### `ValidationRuleDefinitions` — [src/Application/Validation/ValidationRuleDefinitions.cs](../Data%20Quality%20Checker/src/Application/Validation/ValidationRuleDefinitions.cs)
**Purpose:** Defines `ValidationTarget` and the split rule hierarchy: `ScalarRuleDefinition` -> `NotNullOrEmptyRule` (`Completeness`/`NullOrEmpty`) and `RelationalRuleDefinition` -> `UniqueColumnRule` (`Uniqueness`/`DuplicateKey`).

#### `IScalarRuleCompiler` & `ScalarRuleCompiler` — [src/Application/Validation/ScalarRuleCompiler.cs](../Data%20Quality%20Checker/src/Application/Validation/ScalarRuleCompiler.cs)
**Purpose:** Compiles a list of scalar rules into one single-pass SQL statement (`CompiledScalarBatch`) with validated aliases (`Rule_{i}_Fail`) via `Compile(ISqlDialect, string?, string, IReadOnlyList<ScalarRuleDefinition>)`.

#### `IScalarBatchExecutor` & `ScalarBatchExecutor` — [src/Application/Validation/ScalarBatchExecutor.cs](../Data%20Quality%20Checker/src/Application/Validation/ScalarBatchExecutor.cs)
**Purpose:** Executes compiled single-pass scalar SQL batches on the target DB, harvests bounded `DISTINCT` failing PK samples, and probes for uninspected `NULL`/non-surrogate PKs when `samplePks` is empty or smaller than `failedCount`.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `ExecuteAsync(ValidationTarget target, IReadOnlyList<ScalarRuleDefinition> rules, HmacFingerprinter fingerprinter, CancellationToken cancellationToken = default) -> Task<RuleBatchResult>` | Standalone overload: opens a read-only connection + transaction with a `DefaultCommandTimeoutSeconds` linked timeout (translating timeout expiry into `TimeoutException`) and delegates to the 6-arg overload. | **Called By:** `SqliteTargetExecutionIntegrationTests`, standalone callers<br>**Calls:** `ISqlDialectFactory.GetDialect`, `ISqlDialect.OpenReadOnlyConnectionAsync`, `ISqlDialect.BeginReadOnlyTransactionAsync`, 6-arg `ExecuteAsync` |
| `ExecuteAsync(ValidationTarget target, IReadOnlyList<ScalarRuleDefinition> rules, HmacFingerprinter fingerprinter, DbConnection connection, DbTransaction? transaction, CancellationToken cancellationToken = default) -> Task<RuleBatchResult>` | Shared-session overload: runs `CompiledScalarBatch` on caller-supplied `connection`+`transaction`, skips rules with `failedCount <= 0`, fetches `<= 100` `DISTINCT` PKs via `BuildSampleFailingPrimaryKeysSql`, runs `BuildScalarNonSurrogatePkProbeSql` if `samplePks` is empty or `samplePks.Count < failedCount` while all sampled PKs look surrogate, and builds issues via `RuleIssueFactory.CreateIssue`. | **Called By:** `ScanOrchestrator.RunScanAsync`, 4-arg `ExecuteAsync`<br>**Calls:** `IScalarRuleCompiler.Compile`, `ISqlDialect.BuildSampleFailingPrimaryKeysSql`, `ISqlDialect.BuildScalarNonSurrogatePkProbeSql`, `PiiKeyGuard.IsSafeSurrogatePkValue`, `RuleIssueFactory.CreateIssue` |

#### `IRelationalRuleExecutor` & `RelationalRuleExecutor` — [src/Application/Validation/RelationalRuleExecutor.cs](../Data%20Quality%20Checker/src/Application/Validation/RelationalRuleExecutor.cs)
**Purpose:** Executes set-based relational/aggregate rules (`UniqueColumnRule`) inside a shared snapshot transaction, probing for uninspected `NULL`/non-surrogate PKs across all duplicate groups.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `ExecuteAsync(ValidationTarget target, IReadOnlyList<RelationalRuleDefinition> rules, HmacFingerprinter fingerprinter, CancellationToken cancellationToken = default) -> Task<RuleBatchResult>` | Standalone overload: opens a read-only connection + transaction with a `DefaultCommandTimeoutSeconds` linked timeout (translating timeout expiry into `TimeoutException`) and delegates to the 6-arg overload. | **Called By:** `SqliteTargetExecutionIntegrationTests`, standalone callers<br>**Calls:** `ISqlDialectFactory.GetDialect`, `ISqlDialect.OpenReadOnlyConnectionAsync`, `ISqlDialect.BeginReadOnlyTransactionAsync`, 6-arg `ExecuteAsync` |
| `ExecuteAsync(ValidationTarget target, IReadOnlyList<RelationalRuleDefinition> rules, HmacFingerprinter fingerprinter, DbConnection connection, DbTransaction? transaction, CancellationToken cancellationToken = default) -> Task<RuleBatchResult>` | Shared-session overload: runs `BuildUniqueCountSql` per `UniqueColumnRule` on caller-supplied `connection`+`transaction`, skips if `FailedCount <= 0`, fetches `<= 100` `DISTINCT` PKs via `BuildUniqueSamplePrimaryKeysSql`, runs `BuildUniqueNonSurrogatePkProbeSql` if `samplePks` is empty or `samplePks.Count < failedCount` while all sampled PKs look surrogate, and delegates to `RuleIssueFactory.CreateIssue`. | **Called By:** `ScanOrchestrator.RunScanAsync`, 4-arg `ExecuteAsync`<br>**Calls:** `ISqlDialect.BuildUniqueCountSql`, `ISqlDialect.BuildUniqueSamplePrimaryKeysSql`, `ISqlDialect.BuildUniqueNonSurrogatePkProbeSql`, `PiiKeyGuard.IsSafeSurrogatePkValue`, `RuleIssueFactory.CreateIssue` |

#### `RuleBatchResult` & `RuleIssueFactory` — [src/Application/Validation/RuleBatchResult.cs](../Data%20Quality%20Checker/src/Application/Validation/RuleBatchResult.cs)
**Purpose:** Defines `RuleBatchResult(long TotalRows, IReadOnlyList<FoundIssue> Issues)` and internal `RuleIssueFactory` centralizing `FoundIssue` assembly, unified schema resolution, `PiiKeyGuard` invocation, and non-PII JSON metadata serialization.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `RuleIssueFactory.CreateIssue(ValidationTarget target, ValidationRuleDefinition rule, HmacFingerprinter fingerprinter, long totalRows, long failedCount, IEnumerable<string> failingPrimaryKeys, string? failurePredicateSql = null, bool hasUninspectedNonSurrogatePk = false) -> FoundIssue` | Resolves schema via `HmacFingerprinter.ResolveEffectiveSchema`, calls `PiiKeyGuard.BuildBoundedLocators(..., hasUninspectedNonSurrogatePk)`, serializes metadata-only `RuleDefinitionJson`, builds a default description if absent, and links capped `IssueLocator` rows to `FoundIssue.Id`. | **Called By:** `ScalarBatchExecutor.ExecuteAsync`, `RelationalRuleExecutor.ExecuteAsync`<br>**Calls:** `HmacFingerprinter.ResolveEffectiveSchema`, `PiiKeyGuard.BuildBoundedLocators`, `BuildDefaultDescription` |

---

### Domain Layer (`src/Domain/`)

#### `HmacFingerprinter` — [src/Domain/Security/HmacFingerprinter.cs](../Data%20Quality%20Checker/src/Domain/Security/HmacFingerprinter.cs)
**Purpose:** Unifies effective schema defaults across dialects and computes deterministic, keyed `HMAC-SHA256` digests of failing row coordinates without storing raw natural-key PII primary keys.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `HmacFingerprinter(ReadOnlySpan<byte> secretKey)` / `HmacFingerprinter(string secretKey)` | Enforces `MinimumKeyLengthBytes = 16` and stores a private immutable key copy. | **Called By:** `ValidationServiceCollectionExtensions`, tests<br>**Calls:** `Encoding.UTF8.GetBytes` |
| `ResolveEffectiveSchema(DatabaseDialect dialect, string? schemaName) -> string` | Trims `schemaName`; normalizes `"main"` (case-insensitive) on SQLite to `"main"`; otherwise defaults to `"main"` (SQLite), `"dbo"` (SQL Server), and `"public"` (PostgreSQL/MySQL). | **Called By:** `ScanOrchestrator`, `RuleIssueFactory`, `SqliteTargetDialect`, `HmacFingerprinterTests`<br>**Calls:** None |
| `ComputeRowFingerprint(DatabaseDialect dialect, string schemaName, string tableName, string primaryKeyColumn, string rawPrimaryKeyValue) -> string` | Lowercases `schemaName`, `tableName`, and `primaryKeyColumn` for SQLite (preserving exact casing for other dialects and preserving `rawPrimaryKeyValue` casing everywhere), length-prefixes all 5 UTF-8 segments (4-byte big-endian), and returns a 64-char lowercase hex `HMACSHA256` digest. | **Called By:** `PiiKeyGuard.BuildBoundedLocators`, `HmacFingerprinterTests`, `SqliteTargetExecutionIntegrationTests`<br>**Calls:** `BinaryPrimitives.WriteInt32BigEndian`, `HMACSHA256.HashData`, `Convert.ToHexStringLower` |

#### `PiiKeyGuard` — [src/Domain/Security/PiiKeyGuard.cs](../Data%20Quality%20Checker/src/Domain/Security/PiiKeyGuard.cs)
**Purpose:** Enforces the Zero-PII-Retention locator invariant (`MaxSampleLocators = 100`): blocks plaintext PK storage on PII-flagged, PII-named, 9+ digit non-ID integer, or non-surrogate string keys, and downgrades/scrubs an entire batch on runtime anomalies or SQL probe hits. Also defines `GuardedLocatorBatch(EffectiveStrategy, Locators, WasDowngradedAtRuntime)`.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `ResolveInitialStrategy(bool isPrimaryKeyPii, string? primaryKeyColumn) -> LocatorStrategy` | Returns `EphemeralPredicateOnly` if `isPrimaryKeyPii` or `IsPiiColumnName(primaryKeyColumn)` is `true`; otherwise `SurrogatePkSample`. | **Called By:** `BuildBoundedLocators`<br>**Calls:** `IsPiiColumnName` |
| `IsPiiColumnName(string? columnName) -> bool` | Fails closed (`true`) for null/blank/empty-token names. Tokenizes via `TokenizeIdentifier` and matches against 46 single PII tokens and 44 adjacent compound pairs. | **Called By:** `ResolveInitialStrategy`, `IsExplicitSurrogateIdColumn`, `IsSafeSurrogatePkValue`, `ValueMasker.MaskRow`, `PiiKeyGuardTests`<br>**Calls:** `TokenizeIdentifier` |
| `IsExplicitSurrogateIdColumn(string? columnName) -> bool` | Returns `true` iff `!IsPiiColumnName(columnName)` and the last token from `TokenizeIdentifier` is `"id"`, `"rowid"`, or `"identity"`. | **Called By:** `IsSafeSurrogatePkValue`, `PostgresDialect`, `SqliteTargetDialect`, `PiiKeyGuardTests`<br>**Calls:** `IsPiiColumnName`, `TokenizeIdentifier` |
| `IsSafeSurrogatePkValue(string? rawPrimaryKeyValue) -> bool` | Rejects null/blank/padded strings; returns `true` only for `IsCanonicalInt64` or `"D"`/`"N"` `Guid` strings. | **Called By:** 2-arg `IsSafeSurrogatePkValue`, `PiiKeyGuardTests`<br>**Calls:** `IsCanonicalInt64`, `Guid.TryParseExact` |
| `IsSafeSurrogatePkValue(string? rawPrimaryKeyValue, string? primaryKeyColumn) -> bool` | Rejects PII column names and non-surrogate shapes; restricts `>= 9`-digit canonical `Int64` keys to `IsExplicitSurrogateIdColumn(primaryKeyColumn)`. | **Called By:** `BuildBoundedLocators`, `ValueMasker.MaskRow`, `ScalarBatchExecutor`, `RelationalRuleExecutor`, `PiiKeyGuardTests`<br>**Calls:** `IsPiiColumnName`, `IsSafeSurrogatePkValue(string?)`, `IsCanonicalInt64`, `IsExplicitSurrogateIdColumn` |
| `BuildBoundedLocators(HmacFingerprinter fingerprinter, DatabaseDialect dialect, string schemaName, string tableName, string primaryKeyColumn, bool isPrimaryKeyPii, IEnumerable<string> rawFailingPrimaryKeys, bool hasUninspectedNonSurrogatePk = false) -> GuardedLocatorBatch` | Inspects every incoming PK shape (even past the `100`-item cap) via 2-arg `IsSafeSurrogatePkValue`, downgrades & scrubs buffered `SurrogatePkValue`s if any non-surrogate PK appears or if `hasUninspectedNonSurrogatePk` is `true`, caps unique locators at `100`, and computes `HMAC-SHA256` fingerprints. | **Called By:** `RuleIssueFactory.CreateIssue`, tests<br>**Calls:** `ResolveInitialStrategy`, `IsSafeSurrogatePkValue`, `HmacFingerprinter.ComputeRowFingerprint` |

#### Domain System Entities (`src/Domain/SystemEntities/`) & Enums (`src/Domain/Enums/`)
- **Entities:** `ValidationConfiguration`, `ValidationRunIdentifier`, `FoundIssue` (intentionally omits `ActualValue`), `IssueLocator`, `Report`.
- **Enums:** `DatabaseDialect` (with `[JsonConverter(typeof(DatabaseDialectJsonConverter))]` accepting `"postgres"`, `"postgresql"`, `"sqlite"`, `"sqlserver"`, `"mssql"`, `"mysql"` case-insensitively), `DiagnosticCode`, `IssueType`, `LocatorStrategy`, `RuleExecutionMode`, `Severity`, `ValidationRunStatus`.

---

### Infrastructure Layer (`src/Infrastructure/`)

#### `ValidationServiceCollectionExtensions` — [src/Infrastructure/DependencyInjection/ValidationServiceCollectionExtensions.cs](../Data%20Quality%20Checker/src/Infrastructure/DependencyInjection/ValidationServiceCollectionExtensions.cs)
**Purpose:** Registers `SecurityOptions`, singleton `HmacFingerprinter` (requiring `DQC_HMAC_SECRET` or `Security:HmacSecret` outside `Development`), `PostgresDialect`, `SqliteTargetDialect`, `SqlDialectFactory`, `ScalarRuleCompiler`, `ScalarBatchExecutor`, `RelationalRuleExecutor`, `ScanOrchestrator`, and `EphemeralReadThroughService`.

#### `AnsiSqlDialectBase` — [src/Infrastructure/Dialects/AnsiSqlDialectBase.cs](../Data%20Quality%20Checker/src/Infrastructure/Dialects/AnsiSqlDialectBase.cs)
**Purpose:** Shared double-quoted ANSI SQL builder logic for PostgreSQL and SQLite (`StandardCommandTimeoutSeconds = 30`), including `DISTINCT` PK sampling, deterministic `ORDER BY`, non-surrogate PK probe builders, and filtered preview SQL assembly.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `QuoteIdentifier(string identifier) -> string` *(virtual)* | Validates via `SqlIdentifierValidator.ValidateIdentifier` and wraps in `"..."`. | **Called By:** SQL builders & subclasses<br>**Calls:** `SqlIdentifierValidator.ValidateIdentifier` |
| `BuildScalarBatchSelectSql(string? schemaName, string tableName, IReadOnlyList<CompiledScalarCheck> checks) -> string` | Builds single-pass `COUNT(*) AS "TotalRows"` + `COALESCE(SUM(CASE WHEN ...), 0)` query. | **Called By:** `ScalarRuleCompiler.Compile`<br>**Calls:** `FormatTableName`, `SqlIdentifierValidator.ValidateAlias` |
| `BuildSampleFailingPrimaryKeysSql(string? schemaName, string tableName, string primaryKeyColumn, string failurePredicateSql, int limit) -> string` | Builds `SELECT CAST(q."pk" AS TEXT) AS "PkValue" FROM (SELECT DISTINCT "pk" FROM <table> WHERE "pk" IS NOT NULL AND <pred> ORDER BY "pk" ASC LIMIT @Limit) AS q ORDER BY q."pk" ASC;`. | **Called By:** `ScalarBatchExecutor`<br>**Calls:** `ValidateSampleLimit`, `FormatTableName`, `QuoteIdentifier` |
| `BuildScalarNonSurrogatePkProbeSql(string? schemaName, string tableName, string primaryKeyColumn, string failurePredicateSql) -> string` | Probes `LIMIT 1` for any failing row where `("pk" IS NULL OR <BuildNonSurrogatePrimaryKeyPredicate>)`. | **Called By:** `ScalarBatchExecutor`<br>**Calls:** `FormatTableName`, `QuoteIdentifier`, `BuildNonSurrogatePrimaryKeyPredicate` |
| `BuildUniqueCountSql(string? schemaName, string tableName, string columnName) -> string` | Builds `duplicate_groups` CTE (`WHERE col IS NOT NULL GROUP BY col HAVING COUNT(*) > 1`) returning `"TotalRows"` and `"FailedCount"`. | **Called By:** `RelationalRuleExecutor`, tests<br>**Calls:** `FormatTableName`, `QuoteIdentifier` |
| `BuildUniqueSamplePrimaryKeysSql(string? schemaName, string tableName, string primaryKeyColumn, string columnName, int limit) -> string` | Joins against `ORDER BY col ASC LIMIT @Limit` duplicate groups, selects `DISTINCT t."pk" ORDER BY t."pk" ASC LIMIT @Limit`, and projects `CAST(q."pk" AS TEXT)`. | **Called By:** `RelationalRuleExecutor`, tests<br>**Calls:** `ValidateSampleLimit`, `FormatTableName`, `QuoteIdentifier` |
| `BuildUniqueNonSurrogatePkProbeSql(string? schemaName, string tableName, string primaryKeyColumn, string columnName) -> string` | Joins against an **unbounded** `duplicate_groups` subquery to detect any `t."pk" IS NULL` or non-surrogate PK past row `100`. | **Called By:** `RelationalRuleExecutor`<br>**Calls:** `FormatTableName`, `QuoteIdentifier`, `BuildNonSurrogatePrimaryKeyPredicate` |
| `BuildPreviewByPrimaryKeysSql`, `BuildFilteredPreviewByPrimaryKeysSql`, `BuildPreviewByScalarPredicateSql`, `BuildPreviewUniqueDuplicatesSql` | Builds `LIMIT @Limit` live preview queries for `SurrogatePkSample` (with optional `additionalFailurePredicateSql` / `quotedUniqueColumn` re-filtering) and `EphemeralPredicateOnly`. | **Called By:** `PostgresDialect`, `SqliteTargetDialect`, `EphemeralReadThroughService`<br>**Calls:** `FormatTableName`, `QuoteIdentifier` |

#### `PostgresDialect` — [src/Infrastructure/Dialects/PostgresDialect.cs](../Data%20Quality%20Checker/src/Infrastructure/Dialects/PostgresDialect.cs)
**Purpose:** PostgreSQL target dialect backed by `Npgsql`, enforcing `MaxIdentifierByteLength = 63`, `30s` TCP/command timeout caps, `RepeatableRead` + `SET TRANSACTION READ ONLY;`, `pg_catalog` PK type lookup, and POSIX regex non-surrogate PK probing.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `QuoteIdentifier(string identifier) -> string` *(override)* | Validates via `SqlIdentifierValidator.ValidateIdentifier` and rejects identifiers exceeding `63` UTF-8 bytes (`MaxIdentifierByteLength`). | **Called By:** `ScanOrchestrator`, SQL builders<br>**Calls:** `SqlIdentifierValidator.ValidateIdentifier`, `Encoding.UTF8.GetByteCount` |
| `ValidateConnectionString(string connectionString)` *(override)* | Validates non-blank connection string syntax via `NpgsqlConnectionStringBuilder` without opening a socket. | **Called By:** `ScanOrchestrator.RunScanAsync`, tests<br>**Calls:** `NpgsqlConnectionStringBuilder` |
| `BuildNonSurrogatePrimaryKeyPredicate(string qualifiedQuotedPkExpr, string primaryKeyColumn) -> string` *(protected override)* | Generates `(CAST(expr AS TEXT) !~ '^(<intPattern>|<uuidPattern>)$')` enforcing 8-digit cap on non-ID columns and exact `Int64` bounds on explicit ID columns. | **Called By:** `AnsiSqlDialectBase` probe builders<br>**Calls:** `PiiKeyGuard.IsExplicitSurrogateIdColumn` |
| `PreparePreviewByPrimaryKeysAsync(...)` / `BuildTypedPostgresPreviewByPrimaryKeys(...)` | Queries `pg_catalog` (`pg_attribute`/`pg_class`/`pg_namespace`/`pg_type` including domain base types) and binds `long[]`, `decimal[]`, `Guid[]`, `string[]` (for text/varchar/citext/bpchar/name), or `CAST(pk AS TEXT)` fallback with optional predicate re-filtering. | **Called By:** `EphemeralReadThroughService.PreviewAsync`, tests<br>**Calls:** `BuildFilteredPreviewByPrimaryKeysSql` |
| `BuildReadOnlyConnectionBuilder(string connectionString, int timeoutSeconds) -> NpgsqlConnectionStringBuilder` | Caps both TCP `Timeout` and `CommandTimeout` at `timeoutSeconds` (`30s`) when unset (`0`) or higher. | **Called By:** `OpenReadOnlyConnectionAsync`, tests<br>**Calls:** `NpgsqlConnectionStringBuilder` |
| `OpenReadOnlyConnectionAsync` / `BeginReadOnlyTransactionAsync` | Opens `NpgsqlConnection` with capped timeouts and begins an `IsolationLevel.RepeatableRead` transaction running `SET TRANSACTION READ ONLY;`. | **Called By:** `ScanOrchestrator`, executors, `EphemeralReadThroughService`<br>**Calls:** `BuildReadOnlyConnectionBuilder`, `NpgsqlConnection` |

#### `SqliteTargetDialect` — [src/Infrastructure/Dialects/SqliteTargetDialect.cs](../Data%20Quality%20Checker/src/Infrastructure/Dialects/SqliteTargetDialect.cs)
**Purpose:** SQLite target dialect enforcing `SqliteOpenMode.ReadOnly`, internal state-DB self-read blocking (`App_Data/dqc.db` + configured state DBs & WAL/SHM/journal sidecars), `"main"."table"` qualification against `TEMP` shadowing, `PRAGMA query_only = ON`, `BEGIN DEFERRED`, and `sqlite3_interrupt` cancellation.

| Method Signature | What It Does (Plain English) | Called By / Calls |
| :--- | :--- | :--- |
| `SqliteTargetDialect(IConfiguration? configuration = null)` | Accepts optional `IConfiguration` so DI injects `DefaultConnection` and `Dqc:InternalStateConnectionString` for self-read protection while 0-arg construction works in unit tests. | **Called By:** DI (`Program.cs`), tests |
| `ValidateConnectionString(string connectionString)` *(override)* | Parses via `BuildReadOnlyConnectionBuilder` (checking syntax and self-read protection) without opening a file. | **Called By:** `ScanOrchestrator.RunScanAsync`<br>**Calls:** `BuildReadOnlyConnectionBuilder` |
| `FormatTableName(string? schemaName, string tableName) -> string` *(override)* | Resolves schema via `HmacFingerprinter.ResolveEffectiveSchema(DatabaseDialect.Sqlite, schemaName)` and always returns `"schema"."table"` (e.g., `"main"."customers"`) so `TEMP` tables cannot shadow `main`. | **Called By:** `AnsiSqlDialectBase` SQL builders, tests<br>**Calls:** `HmacFingerprinter.ResolveEffectiveSchema`, `QuoteIdentifier` |
| `BuildNonSurrogatePrimaryKeyPredicate(string qualifiedQuotedPkExpr, string primaryKeyColumn) -> string` *(protected override)* | Generates pure built-in SQLite `CAST`/`LENGTH`/`SUBSTR`/`REPLACE`/`GLOB` checks (`NOT (uuidN OR uuidD OR canonicalInt)`) requiring zero extensions. | **Called By:** `AnsiSqlDialectBase` probe builders<br>**Calls:** `PiiKeyGuard.IsExplicitSurrogateIdColumn` |
| `PreparePreviewByPrimaryKeysAsync(...)` *(override)* | Keeps non-integer PKs (including lowercase `"D"` and 32-char `"N"` UUIDs) as `string[]`; for all-integer PKs inspects `PRAGMA "main".table_info("table")` to bind `string[]` (`TEXT`/`CHAR`/`CLOB`), `long[]` (`INT`), or dual `(pk IN @PrimaryKeysStrings OR pk IN @PrimaryKeysInts)` for typeless/`BLOB`/`NUMERIC` columns, applying predicate/unique re-filtering. | **Called By:** `EphemeralReadThroughService.PreviewAsync`<br>**Calls:** `HmacFingerprinter.ResolveEffectiveSchema`, `FormatTableName`, `BuildFilteredPreviewByPrimaryKeysSql` |
| `OpenReadOnlyConnectionAsync` / `BeginReadOnlyTransactionAsync` | Rejects protected internal state DB paths (and `-wal`/`-shm`/`-journal` sidecars, including `file:` URIs), enforces `SqliteOpenMode.ReadOnly` for file-backed DBs, opens `CancellableSqliteConnection` (wiring `CancellationToken` -> `SQLitePCL.raw.sqlite3_interrupt` and translating `SqliteErrorCode == 9` to `OperationCanceledException`), sets `PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;`, and begins a `deferred: true` read transaction on the unwrapped inner `SqliteConnection`. | **Called By:** `ScanOrchestrator`, executors, `EphemeralReadThroughService`, tests<br>**Calls:** `BuildReadOnlyConnectionBuilder`, `BuildProtectedStateDbPaths`, `NormalizeSqliteFilePath` |

#### `SensitiveValueScrubber`, `PiiRedactingDestructuringPolicy`, `PiiRedactingLogEventEnricher`, `SanitizingTextFormatter` (`src/Infrastructure/Logging/`)
- **`SensitiveValueScrubber` ([SensitiveValueScrubber.cs](../Data%20Quality%20Checker/src/Infrastructure/Logging/SensitiveValueScrubber.cs)):** `IsSensitivePropertyName` (strips `-`, `.`, `_` and checks 21 `SensitiveKeyFragments`), `Scrub` / `ScrubCore` (5 `[GeneratedRegex]` patterns with `100ms` timeout and fail-closed `RegexMatchTimeoutException` -> `"[REDACTED]"`).
- **`PiiRedactingDestructuringPolicy` ([PiiRedactingDestructuringPolicy.cs](../Data%20Quality%20Checker/src/Infrastructure/Logging/PiiRedactingDestructuringPolicy.cs)):** Recursively destructures objects, `IDictionary`, `IEnumerable<KeyValuePair<,>>`, and `IEnumerable` sequences, masking sensitive keys/properties and scrubbing strings.
- **`PiiRedactingLogEventEnricher` ([PiiRedactingLogEventEnricher.cs](../Data%20Quality%20Checker/src/Infrastructure/Logging/PiiRedactingLogEventEnricher.cs)):** Masks sensitive top-level keys and recursively scrubs `ScalarValue`, `StructureValue`, `DictionaryValue`, and `SequenceValue` via `ScrubPropertyValue`.
- **`SanitizingTextFormatter` ([SanitizingTextFormatter.cs](../Data%20Quality%20Checker/src/Infrastructure/Logging/SanitizingTextFormatter.cs)):** Scrubs rendered log lines and `LogEvent.Exception.ToString()` before writing to stdout.

#### `DqcDbContext`, `SqliteDatabaseSetup`, `SqlitePragmaConnectionInterceptor` (`src/Infrastructure/Persistence/`)
- **`DqcDbContext` ([DqcDbContext.cs](../Data%20Quality%20Checker/src/Infrastructure/Persistence/DqcDbContext.cs)):** EF Core context mapping all 5 metadata tables with `HasMaxLength` bounds, string-converted enums, indexes, and `DeleteBehavior.Cascade`.
- **`SqliteDatabaseSetup` ([SqliteDatabaseSetup.cs](../Data%20Quality%20Checker/src/Infrastructure/Persistence/SqliteDatabaseSetup.cs)):** Creates parent directories (e.g., `App_Data/`) for file-backed SQLite state DBs while skipping `:memory:` and `SqliteOpenMode.Memory`.
- **`SqlitePragmaConnectionInterceptor` ([SqlitePragmaConnectionInterceptor.cs](../Data%20Quality%20Checker/src/Infrastructure/Persistence/SqlitePragmaConnectionInterceptor.cs)):** Executes `PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;` on every sync and async connection open.

---

## 4. Data Model & SQLite Schema Map

All five tables live inside `App_Data/dqc.db` (created by `20261127144930_InitialSqliteSchema`), configured with `ON DELETE CASCADE` foreign keys and string-stored enums for human readability and safe evolution.

```mermaid
erDiagram
    ValidationConfigurations ||--o{ ValidationRuns : "has runs (CASCADE)"
    ValidationRuns ||--o{ FoundIssues : "records issues (CASCADE)"
    ValidationRuns ||--o{ Reports : "produces summary (CASCADE)"
    FoundIssues ||--o{ IssueLocators : "caps at max 100 locators (CASCADE)"

    ValidationConfigurations {
        TEXT Id PK "Guid"
        TEXT Name "Required, max 200"
        TEXT Dialect "Enum string, max 32"
        TEXT SourceIdentifier "Safe label only (env:VAR / header / cli), max 256"
        TEXT SchemaName "Required, max 128"
        TEXT TableName "Required, max 256"
        TEXT PrimaryKeyColumn "Required, max 256"
        INTEGER IsPrimaryKeyPii "bool (0 or 1)"
        TEXT RulesJson "Serialized column rule list"
        TEXT CreatedAt "UTC DateTime"
    }

    ValidationRuns {
        TEXT Id PK "Guid"
        TEXT ConfigurationId FK "Indexed; references ValidationConfigurations.Id"
        TEXT Dialect "Enum string, max 32"
        TEXT SchemaName "Required, max 128"
        TEXT TableName "Required, max 256"
        TEXT StartedAt "Indexed UTC DateTime"
        TEXT CompletedAt "Nullable UTC DateTime"
        TEXT Status "Pending / Running / Completed / Failed"
        INTEGER TotalRecords "Int64 row count"
    }

    FoundIssues {
        TEXT Id PK "Guid"
        TEXT ValidationRunId FK "Indexed; references ValidationRuns.Id"
        TEXT RuleId "Required, max 128"
        TEXT TableName "Required, max 256"
        TEXT ColumnName "Required, max 256"
        TEXT IssueType "Enum string, max 64"
        TEXT DiagnosticCode "Enum string, max 64"
        TEXT Severity "Enum string, max 32"
        TEXT ExecutionMode "ScalarSinglePass / RelationalAggregate"
        INTEGER TotalRows "Int64"
        INTEGER FailedCount "Int64"
        TEXT LocatorStrategy "SurrogatePkSample / EphemeralPredicateOnly"
        TEXT RuleDefinitionJson "Metadata for live predicate reconstruction"
        TEXT Description "Non-PII human summary, max 1000"
    }

    IssueLocators {
        TEXT Id PK "Guid"
        TEXT FoundIssueId FK "Unique composite with RowFingerprintHmac"
        TEXT RowFingerprintHmac UK "Keyed HMAC-SHA256 hex, max 64"
        TEXT SurrogatePkValue "Nullable max 128; ALWAYS NULL for PII PKs"
    }

    Reports {
        TEXT Id PK "Guid"
        TEXT ValidationRunId FK "Indexed; references ValidationRuns.Id"
        TEXT GeneratedAt "UTC DateTime"
        TEXT Summary "Aggregated non-PII JSON summary"
    }
```

### Why `ActualValue` Is Intentionally Absent

In DQC's original single-ERP prototype, `FoundIssue` stored `string? ActualValue` (the raw failing cell value copied out of the source table). That column was **permanently removed** for three architectural and compliance reasons:

1. **Zero Shadow PII Store (GDPR Art. 5(1)(c) & Breach Surface):** Copying failing emails, tax IDs, salaries, or names into `App_Data/dqc.db` turns a lightweight diagnostic tool into an unregulated replica of customer PII—pulling local SQLite files, WAL journals, and container volume backups into breach-notification and right-to-erasure (DSAR) scope.
2. **Stale Data Elimination:** If a data steward fixes a bad record in the source ERP/OLTP database, any persisted `ActualValue` in DQC immediately becomes stale PII. By storing only counts, `DiagnosticCode`, `RuleDefinitionJson`, and capped `IssueLocators`, the source database remains the single source of truth.
3. **Full Triage Usability Without Persistence:** When a steward needs to inspect failing rows, `EphemeralReadThroughService` reads up to 50 live rows directly from the target DB (`PreparePreviewByPrimaryKeysAsync` with failure-predicate re-filtering for `SurrogatePkSample`, or dialect-reconstructed predicate re-query for `EphemeralPredicateOnly`), masks sensitive values via `ValueMasker`, and streams the JSON response with `Cache-Control: no-store`—giving full diagnostic power with **zero raw cell values ever written to `dqc.db`**.
