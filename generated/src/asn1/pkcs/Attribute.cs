namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class Attribute : Asn1Encodable {
	private DerObjectIdentifier attrType;

	private Asn1Set attrValues;

	/// <summary>return an Attribute object from the given object.</summary>
	/// <param name="o">the object we want converted.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Attribute GetInstance(object o) {
		if (o == null || o is Attribute) {
			return (Attribute)o;
		}
		if (o is Asn1Sequence) {
			return new Attribute((Asn1Sequence)o);
		}
		if (o is AttributePkcs pkcs) {
			return new Attribute((Asn1Sequence)pkcs.ToAsn1Object());
		}
		throw new System.ArgumentException("unknown object in factory: " + o.GetType().GetName());
	}

	private Attribute(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		attrType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		attrValues = Asn1Set.GetInstance(seq.GetObjectAt(1));
	}

	public Attribute(DerObjectIdentifier attrType, Asn1Set attrValues) {
		this.attrType = attrType;
		this.attrValues = attrValues;
	}

	public virtual DerObjectIdentifier AttrType {
		get {
			return attrType;
		}
	}

	public virtual Asn1Set AttrValues {
		get {
			return attrValues;
		}
	}

	public virtual Asn1Encodable[] AttributeValues {
		get {
			return attrValues.ToArray();
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// Attribute ::= SEQUENCE {
	///     attrType OBJECT IDENTIFIER,
	///     attrValues SET OF AttributeValue
	/// }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(attrType, attrValues);
	}
}
