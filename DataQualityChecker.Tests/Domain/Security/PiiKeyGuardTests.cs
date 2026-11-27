using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Domain.SystemEntities;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Domain.Security;

public sealed class PiiKeyGuardTests
{
    private readonly HmacFingerprinter _fingerprinter = new("dqc-unit-test-hmac-secret-key-32b");

    [Fact]
    public void FoundIssue_And_IssueLocator_MustNeverExposeActualValueProperty()
    {
        typeof(FoundIssue).GetProperty("ActualValue").ShouldBeNull();
        typeof(IssueLocator).GetProperty("ActualValue").ShouldBeNull();
    }

    [Theory]
    [InlineData("email", true)]
    [InlineData("E-Mail", true)]
    [InlineData("CustomerEmail", true)]
    [InlineData("UserSSN", true)]
    [InlineData("TaxId", true)]
    [InlineData("VAT Registration No.", true)]
    [InlineData("CIF", true)]
    [InlineData("CNP", true)]
    [InlineData("phone_number", true)]
    [InlineData("IBAN", true)]
    [InlineData("id", false)]
    [InlineData("customer_id", false)]
    [InlineData("OrderLineNo", false)]
    [InlineData("detail_id", false)]
    [InlineData("position_id", false)]
    public void IsPiiColumnName_DetectsPiiWithoutFalsePositivesOnSurrogateNames(string columnName, bool expectedIsPii)
    {
        PiiKeyGuard.IsPiiColumnName(columnName).ShouldBe(expectedIsPii);
    }

    [Theory]
    [InlineData("0", true)]
    [InlineData("42", true)]
    [InlineData("-7", true)]
    [InlineData("9223372036854775807", true)]
    [InlineData("550e8400-e29b-41d4-a716-446655440000", true)]
    [InlineData("550e8400e29b41d4a716446655440000", true)]
    [InlineData("alice@acme.com", false)]
    [InlineData("0722123456", false)]
    [InlineData("+40722123456", false)]
    [InlineData("RO12345678", false)]
    [InlineData(" 42 ", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsSafeSurrogatePkValue_AllowsOnlyCanonicalIntegersAndUuids(string? rawValue, bool expectedSafe)
    {
        PiiKeyGuard.IsSafeSurrogatePkValue(rawValue).ShouldBe(expectedSafe);
    }

    [Fact]
    public void BuildBoundedLocators_ExplicitPiiFlag_SuppressesPlaintextEvenForIntegerPks()
    {
        var batch = PiiKeyGuard.BuildBoundedLocators(
            _fingerprinter,
            DatabaseDialect.PostgreSql,
            "public",
            "customers",
            "id",
            isPrimaryKeyPii: true,
            ["101", "102", "103"]);

        batch.EffectiveStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        batch.WasDowngradedAtRuntime.ShouldBeFalse();
        batch.Locators.Count.ShouldBe(3);
        batch.Locators.ShouldAllBe(l => l.SurrogatePkValue == null && l.RowFingerprintHmac.Length == 64);
    }

    [Fact]
    public void BuildBoundedLocators_PiiColumnHeuristic_SuppressesPlaintextWhenFlagIsFalse()
    {
        var batch = PiiKeyGuard.BuildBoundedLocators(
            _fingerprinter,
            DatabaseDialect.PostgreSql,
            "public",
            "subscribers",
            "CustomerEmail",
            isPrimaryKeyPii: false,
            ["alice@acme.com", "bob@acme.com"]);

        batch.EffectiveStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        batch.Locators.Count.ShouldBe(2);
        batch.Locators.ShouldAllBe(l => l.SurrogatePkValue == null && l.RowFingerprintHmac.Length == 64);
    }

    [Fact]
    public void BuildBoundedLocators_RuntimeNonSurrogateValue_DowngradesAndScrubsEarlierRows()
    {
        // Even if the non-surrogate PK appears past the 100-item cap, the batch must downgrade and scrub all buffered PKs.
        var pks = Enumerable.Range(1, 105).Select(i => i.ToString()).Append("alice@acme.com");

        var batch = PiiKeyGuard.BuildBoundedLocators(
            _fingerprinter,
            DatabaseDialect.SqlServer,
            "dbo",
            "legacy_accounts",
            "account_key",
            isPrimaryKeyPii: false,
            pks);

        batch.EffectiveStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        batch.WasDowngradedAtRuntime.ShouldBeTrue();
        batch.Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        batch.Locators.ShouldAllBe(l => l.SurrogatePkValue == null);
    }

    [Fact]
    public void BuildBoundedLocators_SurrogatePks_CapsAt100AndDeduplicates()
    {
        var pks = Enumerable.Range(1, 150)
            .Concat(Enumerable.Range(1, 30))
            .Select(i => i.ToString());

        var batch = PiiKeyGuard.BuildBoundedLocators(
            _fingerprinter,
            DatabaseDialect.PostgreSql,
            "public",
            "orders",
            "order_id",
            isPrimaryKeyPii: false,
            pks);

        batch.EffectiveStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);
        batch.WasDowngradedAtRuntime.ShouldBeFalse();
        batch.Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        batch.Locators.Select(l => l.SurrogatePkValue).ShouldBe(Enumerable.Range(1, 100).Select(i => i.ToString()));
    }
}
