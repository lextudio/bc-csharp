namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;
using Attribute = Org.BouncyCastle.Asn1.Pkcs.Attribute;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc7894#section-3.2">RFC 7894 §3.2</see>
/// <c>revocationChallenge</c> attribute: an unambiguous replacement for the
/// overloaded PKCS#9 <c>challengePassword</c> attribute when its semantic is
/// the original RFC 2985 certificate-revocation password.
/// </summary>
/// <remarks>
/// <code>
/// revocationChallenge ATTRIBUTE ::= {
///     WITH SYNTAX DirectoryString {ub-aa-revocationChallenge}
///     EQUALITY MATCHING RULE caseExactMatch
///     SINGLE VALUE TRUE
///     ID id-aa-revocationChallenge
/// }
/// ub-aa-revocationChallenge INTEGER ::= 255
/// </code>
/// Identified by <see cref="IPkcsObjectIdentifiers.id_aa_revocationChallenge"/>.
/// </remarks>
public partial class RevocationChallenge : CsrChallengeAttribute {
	public RevocationChallenge(string value) : base(value) {
	}

	public RevocationChallenge(DirectoryString value) : base(value) {
	}

	public static RevocationChallenge GetInstance(object obj) {
		if (obj == null || obj is RevocationChallenge) {
			return (RevocationChallenge)obj;
		}
		return new RevocationChallenge(DirectoryString.GetInstance(obj));
	}

	/// <summary>Extract the <c>revocationChallenge</c> value carried by a PKCS#9 <see cref="Attribute"/>.</summary>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the attribute is not
	///         <see cref="IPkcsObjectIdentifiers.id_aa_revocationChallenge"/> or does not
	///         carry exactly one value.
	/// </remarks>
	public static RevocationChallenge FromAttribute(Attribute attribute) {
		return GetInstance(CsrChallengeAttribute.ExtractValue(attribute, IPkcsObjectIdentifiers.id_aa_revocationChallenge));
	}

	protected override DerObjectIdentifier AttrType {
		get {
			return IPkcsObjectIdentifiers.id_aa_revocationChallenge;
		}
	}
}
