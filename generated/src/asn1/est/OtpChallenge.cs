namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;
using Attribute = Org.BouncyCastle.Asn1.Pkcs.Attribute;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;

/*
 * <a href="https://tools.ietf.org/html/rfc7894#section-3.1">RFC 7894 §3.1</a>
 * {@code otpChallenge} attribute: a one-time password value conveyed as part of
 * a CSR request. The companion OTP generation and verification mechanisms (e.g.
 * RFC 4226 HOTP, RFC 6238 TOTP) are out of scope.
 * <pre>
 * otpChallenge ATTRIBUTE ::= {
 *     WITH SYNTAX DirectoryString {ub-aa-otpChallenge}
 *     EQUALITY MATCHING RULE caseExactMatch
 *     SINGLE VALUE TRUE
 *     ID id-aa-otpChallenge
 * }
 * ub-aa-otpChallenge INTEGER ::= 255
 * </pre>
 * Identified by {@link PKCSObjectIdentifiers#id_aa_otpChallenge}.
 */
public partial class OtpChallenge : CsrChallengeAttribute {
	public OtpChallenge(string value) : base(value) {
	}

	public OtpChallenge(DirectoryString value) : base(value) {
	}

	public static OtpChallenge GetInstance(object obj) {
		if (obj == null || obj is OtpChallenge) {
			return (OtpChallenge)obj;
		}
		return new OtpChallenge(DirectoryString.GetInstance(obj));
	}

	/*
	 * Extract the {@code otpChallenge} value carried by a PKCS#9 {@link Attribute}.
	 *
	 * @throws IllegalArgumentException if the attribute is not
	 *         {@link PKCSObjectIdentifiers#id_aa_otpChallenge} or does not carry
	 *         exactly one value.
	 */
	public static OtpChallenge FromAttribute(Attribute attribute) {
		return GetInstance(CsrChallengeAttribute.ExtractValue(attribute, PkcsObjectIdentifiers.id_aa_otpChallenge));
	}

	protected override DerObjectIdentifier GetAttrType() {
		return PkcsObjectIdentifiers.id_aa_otpChallenge;
	}
}
