namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;
using Attribute = Org.BouncyCastle.Asn1.Pkcs.Attribute;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;

/*
 * <a href="https://tools.ietf.org/html/rfc7894#section-3.3">RFC 7894 §3.3</a>
 * {@code estIdentityLinking} attribute: an unambiguous replacement for the
 * overloaded PKCS#9 {@code challengePassword} attribute when used to convey
 * the {@code tls-unique} value linking the certificate request to the
 * authenticated TLS session per
 * <a href="https://tools.ietf.org/html/rfc7030#section-3.5">RFC 7030 §3.5</a>.
 * <pre>
 * estIdentityLinking ATTRIBUTE ::= {
 *     WITH SYNTAX DirectoryString {ub-aa-est-identity-linking}
 *     EQUALITY MATCHING RULE caseExactMatch
 *     SINGLE VALUE TRUE
 *     ID id-aa-estIdentityLinking
 * }
 * ub-aa-est-identity-linking INTEGER ::= 255
 * </pre>
 * Identified by {@link PKCSObjectIdentifiers#id_aa_estIdentityLinking}.
 */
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

	/*
	 * Extract the {@code estIdentityLinking} value carried by a PKCS#9 {@link Attribute}.
	 *
	 * @throws IllegalArgumentException if the attribute is not
	 *         {@link PKCSObjectIdentifiers#id_aa_estIdentityLinking} or does not
	 *         carry exactly one value.
	 */
	public static EstIdentityLinking FromAttribute(Attribute attribute) {
		return GetInstance(CsrChallengeAttribute.ExtractValue(attribute, PkcsObjectIdentifiers.id_aa_estIdentityLinking));
	}

	protected override DerObjectIdentifier GetAttrType() {
		return PkcsObjectIdentifiers.id_aa_estIdentityLinking;
	}
}
