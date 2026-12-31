namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.5">RFC 5652</see>:
/// Content encryption key delivery mechanisms.
/// </summary>
/// <remarks>
/// <code>
/// OtherRecipientInfo ::= SEQUENCE {
///    oriType OBJECT IDENTIFIER,
///    oriValue ANY DEFINED BY oriType }
/// </code>
/// </remarks>
public partial class OtherRecipientInfo : Asn1Encodable {
	private DerObjectIdentifier oriType;

	private Asn1Encodable oriValue;

	public OtherRecipientInfo(DerObjectIdentifier oriType, Asn1Encodable oriValue) {
		this.oriType = oriType;
		this.oriValue = oriValue;
	}

	private OtherRecipientInfo(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		oriType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		oriValue = seq.GetObjectAt(1);
	}

	/// <summary>Return a OtherRecipientInfo object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static OtherRecipientInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return a OtherRecipientInfo object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="PasswordRecipientInfo"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with OtherRecipientInfo structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static OtherRecipientInfo GetInstance(object obj) {
		if (obj is OtherRecipientInfo) {
			return (OtherRecipientInfo)obj;
		}
		if (obj != null) {
			return new OtherRecipientInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier GetType() {
		return oriType;
	}

	public virtual Asn1Encodable Value {
		get {
			return oriValue;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(oriType, oriValue);
	}
}
