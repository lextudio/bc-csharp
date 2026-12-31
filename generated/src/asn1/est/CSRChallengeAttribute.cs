namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Attribute = Org.BouncyCastle.Asn1.Pkcs.Attribute;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using DerSet = Org.BouncyCastle.Asn1.DerSet;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;

/// <summary>
/// Common base for the three EST CSR-challenge attribute value types defined by
/// <see href="https://tools.ietf.org/html/rfc7894">RFC 7894</see>: <see cref="OtpChallenge"/>,
/// <see cref="RevocationChallenge"/> and <see cref="EstIdentityLinking"/>.
/// </summary>
/// <remarks>
/// Each is a <c>DirectoryString (SIZE (1..255))</c>. RFC 7894 §3 says values SHOULD
/// use the PrintableString encoding where possible and the UTF8String encoding
/// otherwise; this base class picks PrintableString when <c>String</c>-input is in
/// the printable subset and falls back to UTF8String otherwise.
/// </remarks>
public abstract partial class CsrChallengeAttribute : Asn1Encodable {
	private const int MAX_LENGTH = 255;

	private readonly DirectoryString value;

	internal CsrChallengeAttribute(string value) {
		if (value == null) {
			throw new System.ArgumentNullException(null, "value cannot be null");
		}
		CheckLength(value.Length);
		this.value = ChooseEncoding(value);
	}

	internal CsrChallengeAttribute(DirectoryString value) {
		if (value == null) {
			throw new System.ArgumentNullException(null, "value cannot be null");
		}
		CheckLength(value.String.Length);
		this.value = value;
	}

	private static void CheckLength(int len) {
		if (len < 1 || len > MAX_LENGTH) {
			throw new System.ArgumentException("length must be in 1.." + MAX_LENGTH + ", got " + len);
		}
	}

	private static DirectoryString ChooseEncoding(string s) {
		if (Asn1PrintableString.IsPrintableString(s)) {
			return DirectoryString.GetInstance(new DerPrintableString(s));
		}
		return new DirectoryString(s);
	}

	/// <summary>Return the value as a <see cref="DirectoryString"/>.</summary>
	public virtual DirectoryString GetValue() {
		return value;
	}

	/// <summary>
	/// Return the value as a Java <c>String</c>, decoded from whichever
	/// underlying <c>DirectoryString</c> encoding was used.
	/// </summary>
	public virtual string GetString() {
		return value.String;
	}

	/// <summary>
	/// The attribute-type OID for this RFC 7894 attribute. Used by
	/// <see cref="CsrChallengeAttribute.ToAttribute"/> to wrap the value in a PKCS#9 <see cref="Attribute"/>.
	/// </summary>
	protected abstract DerObjectIdentifier GetAttrType();

	/// <summary>
	/// Wrap this value in a PKCS#9 <see cref="Attribute"/> carrying the RFC 7894 OID,
	/// ready for inclusion in a <c>CertificationRequest</c>'s
	/// <c>attributes</c> set (or in a CSR-Attributes response).
	/// </summary>
	/// <returns>an <c>Attribute</c> of the form <c>(oid, {value})</c>.</returns>
	public virtual Attribute ToAttribute() {
		return new Attribute(GetAttrType(), new DerSet(value));
	}

	/// <summary>
	/// Helper for parsing: given an <see cref="Attribute"/> whose <c>attrType</c>
	/// matches the supplied OID, return its single value as an
	/// <see cref="Asn1Encodable"/> suitable for <c>getInstance</c>.
	/// </summary>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the attribute type does not match
	///         the expected OID, or the attribute does not carry exactly one value.
	/// </remarks>
	internal static Asn1Encodable ExtractValue(Attribute attribute, DerObjectIdentifier expected) {
		if (!expected.Equals(attribute.GetAttrType())) {
			throw new System.ArgumentException("attribute is not " + expected + ", got " + attribute.GetAttrType());
		}
		if (attribute.GetAttrValues().Count != 1) {
			throw new System.ArgumentException("RFC 7894 attribute must have exactly one value, got " + attribute.GetAttrValues().Count);
		}
		return attribute.GetAttrValues().GetObjectAt(0);
	}

	public override Asn1Object ToAsn1Object() {
		return value.ToAsn1Object();
	}
}
