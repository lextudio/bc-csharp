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

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</see>:
/// Content encryption key delivery mechanisms.
/// </summary>
/// <remarks>
/// <code>
/// RecipientKeyIdentifier ::= SEQUENCE {
///     subjectKeyIdentifier SubjectKeyIdentifier,
///     date GeneralizedTime OPTIONAL,
///     other OtherKeyAttribute OPTIONAL
/// }
///
/// SubjectKeyIdentifier ::= OCTET STRING
/// </code>
/// </remarks>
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

	/// <summary>Return a RecipientKeyIdentifier object from a tagged object.</summary>
	/// <param name="ato">the tagged object holding the object we want.</param>
	/// <param name="isExplicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static RecipientKeyIdentifier GetInstance(Asn1TaggedObject ato, bool isExplicit) {
		return GetInstance(Asn1Sequence.GetInstance(ato, isExplicit));
	}

	/// <summary>Return a RecipientKeyIdentifier object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="RecipientKeyIdentifier"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with RecipientKeyIdentifier structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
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
