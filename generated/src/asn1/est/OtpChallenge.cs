namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;
using Attribute = Org.BouncyCastle.Asn1.Pkcs.Attribute;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc7894#section-3.1">RFC 7894 §3.1</see>
/// <c>otpChallenge</c> attribute: a one-time password value conveyed as part of
/// a CSR request. The companion OTP generation and verification mechanisms (e.g.
/// RFC 4226 HOTP, RFC 6238 TOTP) are out of scope.
/// </summary>
/// <remarks>
/// <code>
/// otpChallenge ATTRIBUTE ::= {
///     WITH SYNTAX DirectoryString {ub-aa-otpChallenge}
///     EQUALITY MATCHING RULE caseExactMatch
///     SINGLE VALUE TRUE
///     ID id-aa-otpChallenge
/// }
/// ub-aa-otpChallenge INTEGER ::= 255
/// </code>
/// Identified by <see cref="IPkcsObjectIdentifiers.id_aa_otpChallenge"/>.
/// </remarks>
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

	/// <summary>Extract the <c>otpChallenge</c> value carried by a PKCS#9 <see cref="Attribute"/>.</summary>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the attribute is not
	///         <see cref="IPkcsObjectIdentifiers.id_aa_otpChallenge"/> or does not carry
	///         exactly one value.
	/// </remarks>
	public static OtpChallenge FromAttribute(Attribute attribute) {
		return GetInstance(CsrChallengeAttribute.ExtractValue(attribute, IPkcsObjectIdentifiers.id_aa_otpChallenge));
	}

	protected override DerObjectIdentifier AttrType {
		get {
			return IPkcsObjectIdentifiers.id_aa_otpChallenge;
		}
	}
}
