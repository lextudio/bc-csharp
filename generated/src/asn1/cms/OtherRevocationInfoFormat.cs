namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-10.2.1">RFC 5652</a>: OtherRevocationInfoFormat object.
 * <p>
 * <pre>
 * OtherRevocationInfoFormat ::= SEQUENCE {
 *      otherRevInfoFormat OBJECT IDENTIFIER,
 *      otherRevInfo ANY DEFINED BY otherRevInfoFormat }
 * </pre>
 */
public partial class OtherRevocationInfoFormat : Asn1Encodable {
	private DerObjectIdentifier otherRevInfoFormat;

	private Asn1Encodable otherRevInfo;

	public OtherRevocationInfoFormat(DerObjectIdentifier otherRevInfoFormat, Asn1Encodable otherRevInfo) {
		this.otherRevInfoFormat = otherRevInfoFormat;
		this.otherRevInfo = otherRevInfo;
	}

	private OtherRevocationInfoFormat(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		otherRevInfoFormat = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		otherRevInfo = seq.GetObjectAt(1);
	}

	/*
	 * Return a OtherRevocationInfoFormat object from a tagged object.
	 *
	 * @param obj the tagged object holding the object we want.
	 * @param explicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static OtherRevocationInfoFormat GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/*
	 * Return a OtherRevocationInfoFormat object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link OtherRevocationInfoFormat} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with OtherRevocationInfoFormat structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static OtherRevocationInfoFormat GetInstance(object obj) {
		if (obj is OtherRevocationInfoFormat) {
			return (OtherRevocationInfoFormat)obj;
		}
		if (obj != null) {
			return new OtherRevocationInfoFormat(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier InfoFormat {
		get {
			return otherRevInfoFormat;
		}
	}

	public virtual Asn1Encodable Info {
		get {
			return otherRevInfo;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(otherRevInfoFormat, otherRevInfo);
	}
}
