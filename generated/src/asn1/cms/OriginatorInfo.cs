namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.1">RFC 5652</see>: OriginatorInfo object.
/// </summary>
/// <remarks>
/// <code>
/// RFC 3369:
///
/// OriginatorInfo ::= SEQUENCE {
///     certs [0] IMPLICIT CertificateSet OPTIONAL,
///     crls  [1] IMPLICIT CertificateRevocationLists OPTIONAL
/// }
/// CertificateRevocationLists ::= SET OF CertificateList (from X.509)
///
/// RFC 3582 / 5652:
///
/// OriginatorInfo ::= SEQUENCE {
///     certs [0] IMPLICIT CertificateSet OPTIONAL,
///     crls  [1] IMPLICIT RevocationInfoChoices OPTIONAL
/// }
/// RevocationInfoChoices ::= SET OF RevocationInfoChoice
/// RevocationInfoChoice ::= CHOICE {
///     crl CertificateList,
///     other [1] IMPLICIT OtherRevocationInfoFormat }
///
/// OtherRevocationInfoFormat ::= SEQUENCE {
///     otherRevInfoFormat OBJECT IDENTIFIER,
///     otherRevInfo ANY DEFINED BY otherRevInfoFormat }
/// </code>
/// <para>
/// TODO: RevocationInfoChoices / RevocationInfoChoice.
///       Constructor using CertificateSet, CertificationInfoChoices</para>
/// </remarks>
public partial class OriginatorInfo : Asn1Encodable {
	private Asn1Set certs;

	private Asn1Set crls;

	public OriginatorInfo(Asn1Set certs, Asn1Set crls) {
		this.certs = certs;
		this.crls = crls;
	}

	private OriginatorInfo(Asn1Sequence seq) {
		switch (seq.Count) {
		case 0:
			// empty
			break;
		case 1:
			Asn1TaggedObject o = Asn1TaggedObject.GetInstance(seq.GetObjectAt(0), IBerTags.ContextSpecific);
			switch (o.TagNo) {
			case 0:
				certs = Asn1Set.GetInstance(o, false);
				break;
			case 1:
				crls = Asn1Set.GetInstance(o, false);
				break;
			default:
				throw new System.ArgumentException("unknown tag: " + o.TagNo);
			}
			break;
		case 2:
			certs = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(0), IBerTags.ContextSpecific, 0), false);
			crls = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 1), false);
			break;
		default:
			throw new System.ArgumentException("OriginatorInfo too big");
		}
	}

	/// <summary>Return an OriginatorInfo object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static OriginatorInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return an OriginatorInfo object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="OriginatorInfo"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with OriginatorInfo structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static OriginatorInfo GetInstance(object obj) {
		if (obj is OriginatorInfo) {
			return (OriginatorInfo)obj;
		}
		else if (obj != null) {
			return new OriginatorInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual Asn1Set Certificates {
		get {
			return certs;
		}
	}

	public virtual Asn1Set Crls {
		get {
			return crls;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (certs != null) {
			v.Add(new DerTaggedObject(false, 0, certs));
		}
		if (crls != null) {
			v.Add(new DerTaggedObject(false, 1, crls));
		}
		return new DerSequence(v);
	}
}
