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

/*
 * The OtherName object.
 * <pre>
 * OtherName ::= SEQUENCE {
 *      type-id    OBJECT IDENTIFIER,
 *      value      [0] EXPLICIT ANY DEFINED BY type-id }
 * </pre>
 */
public partial class OtherName : Asn1Encodable {
	private readonly DerObjectIdentifier typeID;

	private readonly Asn1Encodable value;

	/*
	 * OtherName factory method.
	 * @param obj the object used to construct an instance of <code>
	 * OtherName</code>. It must be an instance of <code>OtherName
	 * </code> or <code>ASN1Sequence</code>.
	 * @return the instance of <code>OtherName</code> built from the
	 * supplied object.
	 * @throws java.lang.IllegalArgumentException if the object passed
	 * to the factory is not an instance of <code>OtherName</code> or something that
	 * can be converted into an appropriate <code>ASN1Sequence</code>.
	 */
	public static OtherName GetInstance(object obj) {
		if (obj is OtherName) {
			return (OtherName)obj;
		}
		else if (obj != null) {
			return new OtherName(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/*
	 * Base constructor.
	 * @param typeID the type of the other name.
	 * @param value the ANY object that represents the value.
	 */
	public OtherName(DerObjectIdentifier typeID, Asn1Encodable value) {
		this.typeID = typeID;
		this.value = value;
	}

	private OtherName(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.typeID = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		this.value = Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.CONTEXT_SPECIFIC, 0).GetExplicitBaseObject();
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
