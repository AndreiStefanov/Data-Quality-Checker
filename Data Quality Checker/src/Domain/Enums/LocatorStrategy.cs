namespace DataQualityChecker.Domain.Enums;

/// <summary>
/// Determines how failing rows are referenced at rest and inspected live without persisting raw PII.
/// </summary>
public enum LocatorStrategy
{
    /// <summary>
    /// Surrogate numeric/UUID primary keys capped at N = 100 sample locators; live preview queries WHERE pk IN (@pks).
    /// </summary>
    SurrogatePkSample,

    /// <summary>
    /// Plaintext PK storage blocked (natural-key PII PK or non-surrogate string PK);
    /// only keyed HMAC-SHA256 digests are persisted and live preview uses ephemeral predicate re-query.
    /// </summary>
    EphemeralPredicateOnly
}
