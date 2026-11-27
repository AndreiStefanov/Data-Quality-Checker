using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DataQualityChecker.Migrations
{
    /// <inheritdoc />
    public partial class InitialSqliteSchema : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ValidationConfigurations",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Name = table.Column<string>(type: "TEXT", maxLength: 200, nullable: false),
                    Dialect = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    SourceIdentifier = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    SchemaName = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    TableName = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    PrimaryKeyColumn = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    IsPrimaryKeyPii = table.Column<bool>(type: "INTEGER", nullable: false),
                    RulesJson = table.Column<string>(type: "TEXT", nullable: false),
                    CreatedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ValidationConfigurations", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "ValidationRuns",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ConfigurationId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Dialect = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    SchemaName = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    TableName = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    StartedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    CompletedAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    Status = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    TotalRecords = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ValidationRuns", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ValidationRuns_ValidationConfigurations_ConfigurationId",
                        column: x => x.ConfigurationId,
                        principalTable: "ValidationConfigurations",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "FoundIssues",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ValidationRunId = table.Column<Guid>(type: "TEXT", nullable: false),
                    RuleId = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    TableName = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    ColumnName = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    IssueType = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    DiagnosticCode = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    Severity = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    ExecutionMode = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    TotalRows = table.Column<long>(type: "INTEGER", nullable: false),
                    FailedCount = table.Column<long>(type: "INTEGER", nullable: false),
                    LocatorStrategy = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    RuleDefinitionJson = table.Column<string>(type: "TEXT", nullable: false),
                    Description = table.Column<string>(type: "TEXT", maxLength: 1000, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_FoundIssues", x => x.Id);
                    table.ForeignKey(
                        name: "FK_FoundIssues_ValidationRuns_ValidationRunId",
                        column: x => x.ValidationRunId,
                        principalTable: "ValidationRuns",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Reports",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ValidationRunId = table.Column<Guid>(type: "TEXT", nullable: false),
                    GeneratedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    Summary = table.Column<string>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Reports", x => x.Id);
                    table.ForeignKey(
                        name: "FK_Reports_ValidationRuns_ValidationRunId",
                        column: x => x.ValidationRunId,
                        principalTable: "ValidationRuns",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "IssueLocators",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    FoundIssueId = table.Column<Guid>(type: "TEXT", nullable: false),
                    RowFingerprintHmac = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    SurrogatePkValue = table.Column<string>(type: "TEXT", maxLength: 128, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_IssueLocators", x => x.Id);
                    table.ForeignKey(
                        name: "FK_IssueLocators_FoundIssues_FoundIssueId",
                        column: x => x.FoundIssueId,
                        principalTable: "FoundIssues",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_FoundIssues_ValidationRunId",
                table: "FoundIssues",
                column: "ValidationRunId");

            migrationBuilder.CreateIndex(
                name: "IX_IssueLocators_FoundIssueId_RowFingerprintHmac",
                table: "IssueLocators",
                columns: new[] { "FoundIssueId", "RowFingerprintHmac" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Reports_ValidationRunId",
                table: "Reports",
                column: "ValidationRunId");

            migrationBuilder.CreateIndex(
                name: "IX_ValidationRuns_ConfigurationId",
                table: "ValidationRuns",
                column: "ConfigurationId");

            migrationBuilder.CreateIndex(
                name: "IX_ValidationRuns_StartedAt",
                table: "ValidationRuns",
                column: "StartedAt");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "IssueLocators");

            migrationBuilder.DropTable(
                name: "Reports");

            migrationBuilder.DropTable(
                name: "FoundIssues");

            migrationBuilder.DropTable(
                name: "ValidationRuns");

            migrationBuilder.DropTable(
                name: "ValidationConfigurations");
        }
    }
}
