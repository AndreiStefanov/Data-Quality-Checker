using System.Text;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Domain.Security;

public sealed class HmacFingerprinterTests
{
    private const string TestSecret = "dqc-unit-test-hmac-secret-key-32b";

    [Fact]
    public void Constructor_Throws_WhenSecretKeyIsShorterThanMinimum()
    {
        var ex = Should.Throw<ArgumentException>(() => new HmacFingerprinter("short-key"));
        ex.ParamName.ShouldBe("secretKey");
    }

    [Fact]
    public void ComputeRowFingerprint_IsDeterministicLowercaseSha256Hex()
    {
        var fingerprinter = new HmacFingerprinter(TestSecret);

        var first = fingerprinter.ComputeRowFingerprint(
            DatabaseDialect.PostgreSql,
            "public",
            "customers",
            "email",
            "alice@acme.com");

        var second = fingerprinter.ComputeRowFingerprint(
            DatabaseDialect.PostgreSql,
            "public",
            "customers",
            "email",
            "alice@acme.com");

        first.Length.ShouldBe(64);
        first.ShouldBe(first.ToLowerInvariant());
        first.ShouldBe(second);
    }

    [Fact]
    public void ComputeRowFingerprint_PreventsDelimiterCollisionViaLengthPrefixing()
    {
        var fingerprinter = new HmacFingerprinter(Encoding.UTF8.GetBytes(TestSecret));

        var left = fingerprinter.ComputeRowFingerprint(
            DatabaseDialect.SqlServer,
            "dbo",
            "a|b",
            "c",
            "1");

        var right = fingerprinter.ComputeRowFingerprint(
            DatabaseDialect.SqlServer,
            "dbo",
            "a",
            "b|c",
            "1");

        left.ShouldNotBe(right);
    }

    [Fact]
    public void ComputeRowFingerprint_DiffersAcrossSecretsAndDialects()
    {
        var fp1 = new HmacFingerprinter(TestSecret);
        var fp2 = new HmacFingerprinter("another-distinct-test-secret-key");

        var pgHash = fp1.ComputeRowFingerprint(DatabaseDialect.PostgreSql, "public", "orders", "id", "42");
        var sqlHash = fp1.ComputeRowFingerprint(DatabaseDialect.SqlServer, "public", "orders", "id", "42");
        var otherKeyHash = fp2.ComputeRowFingerprint(DatabaseDialect.PostgreSql, "public", "orders", "id", "42");

        pgHash.ShouldNotBe(sqlHash);
        pgHash.ShouldNotBe(otherKeyHash);
    }
}
