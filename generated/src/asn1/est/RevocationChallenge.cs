namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;
using Attribute = Org.BouncyCastle.Asn1.Pkcs.Attribute;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;

/*
 * <a href="https://tools.ietf.org/html/rfc7894#section-3.2">RFC 7894 §3.2</a>
 * {@code revocationChallenge} attribute: an unambiguous replacement for the
 * overloaded PKCS#9 {@code challengePassword} attribute when its semantic is
 * the original RFC 2985 certificate-revocation password.
 * <pre>
 * revocationChallenge ATTRIBUTE ::= {
 *     WITH SYNTAX DirectoryString {ub-aa-revocationChallenge}
 *     EQUALITY MATCHING RULE caseExactMatch
 *     SINGLE VALUE TRUE
 *     ID id-aa-revocationChallenge
 * }
 * ub-aa-revocationChallenge INTEGER ::= 255
 * </pre>
 * Identified by {@link PKCSObjectIdentifiers#id_aa_revocationChallenge}.
 */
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

	/*
	 * Extract the {@code revocationChallenge} value carried by a PKCS#9 {@link Attribute}.
	 *
	 * @throws IllegalArgumentException if the attribute is not
	 *         {@link PKCSObjectIdentifiers#id_aa_revocationChallenge} or does not
	 *         carry exactly one value.
	 */
	public static RevocationChallenge FromAttribute(Attribute attribute) {
		return GetInstance(CsrChallengeAttribute.ExtractValue(attribute, PkcsObjectIdentifiers.id_aa_revocationChallenge));
	}

	protected override DerObjectIdentifier GetAttrType() {
		return PkcsObjectIdentifiers.id_aa_revocationChallenge;
	}
}
