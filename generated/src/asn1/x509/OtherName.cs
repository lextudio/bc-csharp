namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>The OtherName object.</summary>
/// <remarks>
/// <code>
/// OtherName ::= SEQUENCE {
///      type-id    OBJECT IDENTIFIER,
///      value      [0] EXPLICIT ANY DEFINED BY type-id }
/// </code>
/// </remarks>
public partial class OtherName : Asn1Encodable {
	private readonly DerObjectIdentifier typeID;

	private readonly Asn1Encodable value;

	/// <summary>OtherName factory method.</summary>
	/// <param name="obj">
	/// the object used to construct an instance of <c>
	/// OtherName</c>. It must be an instance of <c>OtherName
	/// </c> or <c>ASN1Sequence</c>.
	/// </param>
	/// <returns>
	/// the instance of <c>OtherName</c> built from the
	/// supplied object.
	/// </returns>
	/// <remarks>
	/// Throws <c>java.lang.IllegalArgumentException</c> if the object passed
	/// to the factory is not an instance of <c>OtherName</c> or something that
	/// can be converted into an appropriate <c>ASN1Sequence</c>.
	/// </remarks>
	public static OtherName GetInstance(object obj) {
		if (obj is OtherName) {
			return (OtherName)obj;
		}
		else if (obj != null) {
			return new OtherName(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Base constructor.</summary>
	/// <param name="typeID">the type of the other name.</param>
	/// <param name="value">the ANY object that represents the value.</param>
	public OtherName(DerObjectIdentifier typeID, Asn1Encodable value) {
		this.typeID = typeID;
		this.value = value;
	}

	private OtherName(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.typeID = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		this.value = Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0).ExplicitBaseObject;
	}

	public virtual DerObjectIdentifier TypeID {
		get {
			return typeID;
		}
	}

	public virtual Asn1Encodable Value {
		get {
			return value;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(typeID, new DerTaggedObject(true, 0, value));
	}
}
