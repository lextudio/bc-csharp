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
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.3">RFC 5652</see>:
/// Content encryption key delivery mechanisms.
/// </summary>
/// <remarks>
/// <code>
/// KEKIdentifier ::= SEQUENCE {
///     keyIdentifier OCTET STRING,
///     date GeneralizedTime OPTIONAL,
///     other OtherKeyAttribute OPTIONAL
/// }
/// </code>
/// </remarks>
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

	/// <summary>Return a KEKIdentifier object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static KekIdentifier GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return a KEKIdentifier object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="KekIdentifier"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with KEKIdentifier structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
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
