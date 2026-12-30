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

/*
 * Common base for the three EST CSR-challenge attribute value types defined by
 * <a href="https://tools.ietf.org/html/rfc7894">RFC 7894</a>: {@link OtpChallenge},
 * {@link RevocationChallenge} and {@link EstIdentityLinking}.
 * <p>
 * Each is a {@code DirectoryString (SIZE (1..255))}. RFC 7894 §3 says values SHOULD
 * use the PrintableString encoding where possible and the UTF8String encoding
 * otherwise; this base class picks PrintableString when {@link String}-input is in
 * the printable subset and falls back to UTF8String otherwise.
 */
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
		CheckLength(value.GetString().Length);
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

	/*
	 * Return the value as a {@link DirectoryString}.
	 */
	public virtual DirectoryString GetValue() {
		return value;
	}

	/*
	 * Return the value as a Java {@link String}, decoded from whichever
	 * underlying {@code DirectoryString} encoding was used.
	 */
	public virtual string GetString() {
		return value.GetString();
	}

	/*
	 * The attribute-type OID for this RFC 7894 attribute. Used by
	 * {@link #toAttribute()} to wrap the value in a PKCS#9 {@link Attribute}.
	 */
	protected abstract DerObjectIdentifier GetAttrType();

	/*
	 * Wrap this value in a PKCS#9 {@link Attribute} carrying the RFC 7894 OID,
	 * ready for inclusion in a {@code CertificationRequest}'s
	 * {@code attributes} set (or in a CSR-Attributes response).
	 *
	 * @return an {@code Attribute} of the form {@code (oid, {value})}.
	 */
	public virtual Attribute ToAttribute() {
		return new Attribute(GetAttrType(), new DerSet(value));
	}

	/*
	 * Helper for parsing: given an {@link Attribute} whose {@code attrType}
	 * matches the supplied OID, return its single value as an
	 * {@link ASN1Encodable} suitable for {@code getInstance}.
	 *
	 * @throws IllegalArgumentException if the attribute type does not match
	 *         the expected OID, or the attribute does not carry exactly one value.
	 */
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
