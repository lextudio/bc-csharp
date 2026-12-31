namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;
using Attribute = Org.BouncyCastle.Asn1.Pkcs.Attribute;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc7894#section-3.3">RFC 7894 §3.3</see>
/// <c>estIdentityLinking</c> attribute: an unambiguous replacement for the
/// overloaded PKCS#9 <c>challengePassword</c> attribute when used to convey
/// the <c>tls-unique</c> value linking the certificate request to the
/// authenticated TLS session per
/// <see href="https://tools.ietf.org/html/rfc7030#section-3.5">RFC 7030 §3.5</see>.
/// </summary>
/// <remarks>
/// <code>
/// estIdentityLinking ATTRIBUTE ::= {
///     WITH SYNTAX DirectoryString {ub-aa-est-identity-linking}
///     EQUALITY MATCHING RULE caseExactMatch
///     SINGLE VALUE TRUE
///     ID id-aa-estIdentityLinking
/// }
/// ub-aa-est-identity-linking INTEGER ::= 255
/// </code>
/// Identified by <see cref="IPkcsObjectIdentifiers.id_aa_estIdentityLinking"/>.
/// </remarks>
public partial class EstIdentityLinking : CsrChallengeAttribute {
	public EstIdentityLinking(string value) : base(value) {
	}

	public EstIdentityLinking(DirectoryString value) : base(value) {
	}

	public static EstIdentityLinking GetInstance(object obj) {
		if (obj == null || obj is EstIdentityLinking) {
			return (EstIdentityLinking)obj;
		}
		return new EstIdentityLinking(DirectoryString.GetInstance(obj));
	}

	/// <summary>Extract the <c>estIdentityLinking</c> value carried by a PKCS#9 <see cref="Attribute"/>.</summary>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the attribute is not
	///         <see cref="IPkcsObjectIdentifiers.id_aa_estIdentityLinking"/> or does not
	///         carry exactly one value.
	/// </remarks>
	public static EstIdentityLinking FromAttribute(Attribute attribute) {
		return GetInstance(CsrChallengeAttribute.ExtractValue(attribute, IPkcsObjectIdentifiers.id_aa_estIdentityLinking));
	}

	protected override DerObjectIdentifier AttrType {
		get {
			return IPkcsObjectIdentifiers.id_aa_estIdentityLinking;
		}
	}
}
