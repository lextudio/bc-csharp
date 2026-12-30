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
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <p>
 * <pre>
 * RecipientKeyIdentifier ::= SEQUENCE {
 *     subjectKeyIdentifier SubjectKeyIdentifier,
 *     date GeneralizedTime OPTIONAL,
 *     other OtherKeyAttribute OPTIONAL
 * }
 *
 * SubjectKeyIdentifier ::= OCTET STRING
 * </pre>
 */
public partial class RecipientKeyIdentifier : Asn1Encodable {
	private Asn1OctetString subjectKeyIdentifier;

	private Asn1GeneralizedTime date;

	private global::Org.BouncyCastle.Asn1.Cms.OtherKeyAttribute other;

	public RecipientKeyIdentifier(Asn1OctetString subjectKeyIdentifier, Asn1GeneralizedTime date, global::Org.BouncyCastle.Asn1.Cms.OtherKeyAttribute other) {
		this.subjectKeyIdentifier = subjectKeyIdentifier;
		this.date = date;
		this.other = other;
	}

	public RecipientKeyIdentifier(byte[] subjectKeyIdentifier, Asn1GeneralizedTime date, global::Org.BouncyCastle.Asn1.Cms.OtherKeyAttribute other) {
		this.subjectKeyIdentifier = new DerOctetString(subjectKeyIdentifier);
		this.date = date;
		this.other = other;
	}

	public RecipientKeyIdentifier(byte[] subjectKeyIdentifier) : this(subjectKeyIdentifier, null, null) {
	}

	private RecipientKeyIdentifier(Asn1Sequence seq) {
		subjectKeyIdentifier = Asn1OctetString.GetInstance(seq.GetObjectAt(0));
		switch (seq.Count) {
		case 1:
			break;
		case 2:
			if (seq.GetObjectAt(1) is Asn1GeneralizedTime) {
				date = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(1));
			}
			else {
				other = global::Org.BouncyCastle.Asn1.Cms.OtherKeyAttribute.GetInstance(seq.GetObjectAt(1));
			}
			break;
		case 3:
			date = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(1));
			other = global::Org.BouncyCastle.Asn1.Cms.OtherKeyAttribute.GetInstance(seq.GetObjectAt(2));
			break;
		default:
			throw new System.ArgumentException("Invalid RecipientKeyIdentifier");
		}
	}

	/*
	 * Return a RecipientKeyIdentifier object from a tagged object.
	 *
	 * @param ato the tagged object holding the object we want.
	 * @param isExplicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static RecipientKeyIdentifier GetInstance(Asn1TaggedObject ato, bool isExplicit) {
		return GetInstance(Asn1Sequence.GetInstance(ato, isExplicit));
	}

	/*
	 * Return a RecipientKeyIdentifier object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link RecipientKeyIdentifier} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with RecipientKeyIdentifier structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static RecipientKeyIdentifier GetInstance(object obj) {
		if (obj is RecipientKeyIdentifier) {
			return (RecipientKeyIdentifier)obj;
		}
		if (obj != null) {
			return new RecipientKeyIdentifier(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual Asn1OctetString SubjectKeyIdentifier {
		get {
			return subjectKeyIdentifier;
		}
	}

	public virtual Asn1GeneralizedTime Date {
		get {
			return date;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Cms.OtherKeyAttribute OtherKeyAttribute {
		get {
			return other;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(subjectKeyIdentifier);
		if (date != null) {
			v.Add(date);
		}
		if (other != null) {
			v.Add(other);
		}
		return new DerSequence(v);
	}
}
