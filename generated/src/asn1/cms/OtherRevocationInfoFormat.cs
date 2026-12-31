namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-10.2.1">RFC 5652</see>: OtherRevocationInfoFormat object.
/// </summary>
/// <remarks>
/// <code>
/// OtherRevocationInfoFormat ::= SEQUENCE {
///      otherRevInfoFormat OBJECT IDENTIFIER,
///      otherRevInfo ANY DEFINED BY otherRevInfoFormat }
/// </code>
/// </remarks>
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

	/// <summary>Return a OtherRevocationInfoFormat object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static OtherRevocationInfoFormat GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return a OtherRevocationInfoFormat object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="OtherRevocationInfoFormat"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with OtherRevocationInfoFormat structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(otherRevInfoFormat, otherRevInfo);
	}
}
