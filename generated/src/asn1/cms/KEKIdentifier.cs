namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2.3">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <p>
 * <pre>
 * KEKIdentifier ::= SEQUENCE {
 *     keyIdentifier OCTET STRING,
 *     date GeneralizedTime OPTIONAL,
 *     other OtherKeyAttribute OPTIONAL
 * }
 * </pre>
 */
public partial class KekIdentifier : Asn1Encodable {
	private Asn1OctetString keyIdentifier;

	private Asn1GeneralizedTime date;

	private OtherKeyAttribute other;

	public KekIdentifier(byte[] keyIdentifier, Asn1GeneralizedTime date, OtherKeyAttribute other) {
		this.keyIdentifier = new DerOctetString(keyIdentifier);
		this.date = date;
		this.other = other;
	}

	private KekIdentifier(Asn1Sequence seq) {
		keyIdentifier = Asn1OctetString.GetInstance(seq.GetObjectAt(0));
		switch (seq.Count) {
		case 1:
			break;
		case 2:
			if (seq.GetObjectAt(1) is Asn1GeneralizedTime) {
				date = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(1));
			}
			else {
				other = OtherKeyAttribute.GetInstance(seq.GetObjectAt(1));
			}
			break;
		case 3:
			date = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(1));
			other = OtherKeyAttribute.GetInstance(seq.GetObjectAt(2));
			break;
		default:
			throw new System.ArgumentException("Invalid KEKIdentifier");
		}
	}

	/*
	 * Return a KEKIdentifier object from a tagged object.
	 *
	 * @param obj the tagged object holding the object we want.
	 * @param explicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static KekIdentifier GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/*
	 * Return a KEKIdentifier object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link KEKIdentifier} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with KEKIdentifier structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static KekIdentifier GetInstance(object obj) {
		if (obj == null || obj is KekIdentifier) {
			return (KekIdentifier)obj;
		}
		if (obj is Asn1Sequence) {
			return new KekIdentifier((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("Invalid KEKIdentifier: " + obj.GetType().GetName());
	}

	public virtual Asn1OctetString KeyIdentifier {
		get {
			return keyIdentifier;
		}
	}

	public virtual Asn1GeneralizedTime Date {
		get {
			return date;
		}
	}

	public virtual OtherKeyAttribute Other {
		get {
			return other;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(keyIdentifier);
		if (date != null) {
			v.Add(date);
		}
		if (other != null) {
			v.Add(other);
		}
		return new DerSequence(v);
	}
}
