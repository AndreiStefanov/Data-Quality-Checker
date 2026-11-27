using DataQualityChecker.Application.Preview;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Application.Preview;

public sealed class ValueMaskerTests
{
    [Theory]
    [InlineData("alice@acme.com", "a***@acme.com")]
    [InlineData("a@domain.com", "a***@domain.com")]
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
}
