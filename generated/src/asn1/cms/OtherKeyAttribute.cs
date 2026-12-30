namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-10.2.7">RFC 5652</a>: OtherKeyAttribute object.
 * <p>
 * <pre>
 * OtherKeyAttribute ::= SEQUENCE {
 *     keyAttrId OBJECT IDENTIFIER,
 *     keyAttr ANY DEFINED BY keyAttrId OPTIONAL
 * }
 * </pre>
 */
public partial class OtherKeyAttribute : Asn1Encodable {
	private DerObjectIdentifier keyAttrId;

	private Asn1Encodable keyAttr;

	/*
	 * Return an OtherKeyAttribute object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link OtherKeyAttribute} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with OtherKeyAttribute structure inside
	 * </ul>
	 *
	 * @param o the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static OtherKeyAttribute GetInstance(object o) {
		if (o is OtherKeyAttribute) {
			return (OtherKeyAttribute)o;
		}
		if (o != null) {
			return new OtherKeyAttribute(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private OtherKeyAttribute(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		keyAttrId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			keyAttr = seq.GetObjectAt(1);
		}
	}

	public OtherKeyAttribute(DerObjectIdentifier keyAttrId, Asn1Encodable keyAttr) {
		this.keyAttrId = keyAttrId;
		this.keyAttr = keyAttr;
	}

	public virtual DerObjectIdentifier KeyAttrId {
		get {
			return keyAttrId;
		}
	}

	public virtual Asn1Encodable KeyAttr {
		get {
			return keyAttr;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(keyAttrId);
		if (keyAttr != null) {
			v.Add(keyAttr);
		}
		return new DerSequence(v);
	}
}
