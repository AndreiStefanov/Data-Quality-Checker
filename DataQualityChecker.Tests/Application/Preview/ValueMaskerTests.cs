using DataQualityChecker.Application.Preview;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Application.Preview;

public sealed class ValueMaskerTests
{
    [Theory]
    [InlineData("alice@acme.com", "a***@acme.com")]
    [InlineData("a@domain.com", "a***@domain.com")]
    [InlineData("jane.doe@secretcorp.test", "j***@secretcorp.test")]
    [InlineData("RO123456", "R***56")]
    [InlineData("Bob", "***")]
    [InlineData("   ", "[WHITESPACE]")]
    [InlineData("", "")]
    public void MaskString_MasksEmailsAndGeneralStringsPredictably(string input, string expected)
    {
        ValueMasker.MaskString(input).ShouldBe(expected);
    }

    [Fact]
    public void MaskRow_PreservesSurrogateNumericPkButMasksPiiPkAndNonPkColumns()
    {
        var raw = new Dictionary<string, object>
        {
            ["id"] = 42L,
            ["email"] = "alice@acme.com",
            ["full_name"] = "Alice Example"
        };

        var masked = ValueMasker.MaskRow(raw, primaryKeyColumn: "id", isPrimaryKeyPii: false, unmask: false);
        masked["id"].ShouldBe(42L);
        masked["email"].ShouldBe("a***@acme.com");
        masked["full_name"].ShouldBe("A***le");

        var piiPkRaw = new Dictionary<string, object>
        {
            ["email"] = "alice@acme.com",
            ["status"] = "pending"
        };

        var piiPkMasked = ValueMasker.MaskRow(piiPkRaw, primaryKeyColumn: "email", isPrimaryKeyPii: true, unmask: false);
        piiPkMasked["email"].ShouldBe("a***@acme.com");
        piiPkMasked["status"].ShouldBe("p***ng");
    }

    [Fact]
    public void MaskRow_UnmaskTrue_ReturnsRawValues()
    {
        var raw = new Dictionary<string, object>
        {
            ["id"] = 42L,
            ["email"] = "alice@acme.com"
        };

        var unmasked = ValueMasker.MaskRow(raw, primaryKeyColumn: "id", isPrimaryKeyPii: false, unmask: true);
        unmasked["id"].ShouldBe(42L);
        unmasked["email"].ShouldBe("alice@acme.com");
    }

    public static IEnumerable<object[]> IntegralPrimaryKeyValues()
    {
        yield return new object[] { (byte)42 };
        yield return new object[] { (short)42 };
        yield return new object[] { 42 };
        yield return new object[] { 42L };
        yield return new object[] { 42UL };
    }

    [Theory]
    [MemberData(nameof(IntegralPrimaryKeyValues))]
    public void MaskRow_IntegerPkWithIsPrimaryKeyPiiTrue_MasksAllIntegralTypes(object pkValue)
    {
        var idRow = new Dictionary<string, object> { ["id"] = pkValue };
        var idMasked = ValueMasker.MaskRow(idRow, primaryKeyColumn: "id", isPrimaryKeyPii: true, unmask: false);
        idMasked["id"].ShouldBe("***");

        var ssnRow = new Dictionary<string, object> { ["ssn"] = pkValue };
        var ssnMasked = ValueMasker.MaskRow(ssnRow, primaryKeyColumn: "ssn", isPrimaryKeyPii: true, unmask: false);
        ssnMasked["ssn"].ShouldBe("***");
    }

    [Theory]
    [InlineData("ssn", 123456789L)]
    [InlineData("cnp", 1850101123456L)]
    [InlineData("tax_id", 987654321)]
    public void MaskRow_IntegerPkWithPiiColumnName_MasksEvenWhenFlagFalse(string pkColumn, object pkValue)
    {
        var raw = new Dictionary<string, object> { [pkColumn] = pkValue };
        var masked = ValueMasker.MaskRow(raw, primaryKeyColumn: pkColumn, isPrimaryKeyPii: false, unmask: false);

        masked[pkColumn].ShouldBe("***");
    }

    [Fact]
    public void MaskRow_NonPkIntegerColumns_MaskWhenMaskedAndPreserveWhenUnmasked()
    {
        var raw = new Dictionary<string, object>
        {
            ["id"] = 42L,
            ["cnp"] = 1850101123456L,
            ["tier"] = 2,
            ["salary_cents"] = 500000,
            ["is_active"] = true
        };

        var masked = ValueMasker.MaskRow(raw, primaryKeyColumn: "id", isPrimaryKeyPii: false, unmask: false);
        masked["id"].ShouldBe(42L);
        masked["cnp"].ShouldBe("***");
        masked["tier"].ShouldBe("***");
        masked["salary_cents"].ShouldBe("***");
        masked["is_active"].ShouldBe(true);

        var unmasked = ValueMasker.MaskRow(raw, primaryKeyColumn: "id", isPrimaryKeyPii: false, unmask: true);
        unmasked["id"].ShouldBe(42L);
        unmasked["cnp"].ShouldBe(1850101123456L);
        unmasked["tier"].ShouldBe(2);
        unmasked["salary_cents"].ShouldBe(500000);
        unmasked["is_active"].ShouldBe(true);
    }

    [Fact]
    public void MaskRow_AmbiguousPkColumnWithNaturalKeyInteger_MasksToTripleAsterisk()
    {
        var raw = new Dictionary<string, object>
        {
            ["account_key"] = 1850101123456L
        };

        var masked = ValueMasker.MaskRow(raw, primaryKeyColumn: "account_key", isPrimaryKeyPii: false, unmask: false);
        masked["account_key"].ShouldBe("***");
    }

    [Fact]
    public void MaskRow_ValidSurrogateIntegerAndGuidPrimaryKeys_RemainVisibleWhenMasked()
    {
        var intRaw = new Dictionary<string, object> { ["id"] = 42L };
        var intMasked = ValueMasker.MaskRow(intRaw, primaryKeyColumn: "id", isPrimaryKeyPii: false, unmask: false);
        intMasked["id"].ShouldBe(42L);

        var guid = Guid.Parse("550e8400-e29b-41d4-a716-446655440000");
        var guidRaw = new Dictionary<string, object> { ["id"] = guid };
        var guidMasked = ValueMasker.MaskRow(guidRaw, primaryKeyColumn: "id", isPrimaryKeyPii: false, unmask: false);
        guidMasked["id"].ShouldBe(guid);
    }

    [Fact]
    public void MaskRow_NonSurrogateTypesOnPkColumn_MaskToTripleAsterisk()
    {
        var boolPk = ValueMasker.MaskRow(
            new Dictionary<string, object> { ["id"] = true },
            primaryKeyColumn: "id",
            isPrimaryKeyPii: false,
            unmask: false);
        boolPk["id"].ShouldBe("***");

        var decimalPk = ValueMasker.MaskRow(
            new Dictionary<string, object> { ["id"] = 42.5m },
            primaryKeyColumn: "id",
            isPrimaryKeyPii: false,
            unmask: false);
        decimalPk["id"].ShouldBe("***");

        var doublePk = ValueMasker.MaskRow(
            new Dictionary<string, object> { ["id"] = 42.5d },
            primaryKeyColumn: "id",
            isPrimaryKeyPii: false,
            unmask: false);
        doublePk["id"].ShouldBe("***");

        var datePk = ValueMasker.MaskRow(
            new Dictionary<string, object> { ["id"] = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc) },
            primaryKeyColumn: "id",
            isPrimaryKeyPii: false,
            unmask: false);
        datePk["id"].ShouldBe("***");
    }

    [Fact]
    public void MaskString_FreeTextWithAtSign_MasksViaGeneralRuleWithoutLeakingSuffix()
    {
        var masked = ValueMasker.MaskString("Call @ 5pm: John Doe, SSN 123-45-6789");
        masked.ShouldBe("C***89");
        masked.ShouldNotContain("5pm");
        masked.ShouldNotContain("123-45-6789");
    }

    [Fact]
    public void MaskString_AtPrefixedHandles_MaskViaGeneralRuleWithoutLeakingHandle()
    {
        var longHandle = ValueMasker.MaskString("@secret_user_handle");
        longHandle.ShouldBe("@***le");
        longHandle.ShouldNotContain("secret_user_handle");

        ValueMasker.MaskString("@bob").ShouldBe("***");
    }

    [Theory]
    [InlineData("work@acme.com; personal.name@gmail.com")]
    [InlineData("work@acme.com,personal@gmail.com")]
    public void MaskString_MultiEmailStrings_MaskViaGeneralRuleWithoutLeakingSecondEmail(string input)
    {
        var masked = ValueMasker.MaskString(input);
        masked.ShouldBe("w***om");
        masked.ShouldNotContain("personal");
        masked.ShouldNotContain("gmail.com");
    }

    [Theory]
    [InlineData("user@localhost", "u***st")]
    [InlineData("user@.bad.com", "u***om")]
    [InlineData("user@bad..com", "u***om")]
    [InlineData("a@b.1", "a***.1")]
    [InlineData(".alice@acme.com", ".***om")]
    [InlineData("alice.@acme.com", "a***om")]
    [InlineData("alice..bob@acme.com", "a***om")]
    [InlineData("alice/bob@acme.com", "a***om")]
    [InlineData("alice'bob@acme.com", "a***om")]
    public void MaskString_InvalidEmailSyntax_FallsBackToGeneralMasking(string input, string expected)
    {
        ValueMasker.MaskString(input).ShouldBe(expected);
    }
}
