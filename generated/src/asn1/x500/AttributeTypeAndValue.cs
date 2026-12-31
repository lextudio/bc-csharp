namespace Org.BouncyCastle.Asn1.X500;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>Holding class for the AttributeTypeAndValue structures that make up an RDN.</summary>
public partial class AttributeTypeAndValue : Asn1Encodable {
	private DerObjectIdentifier type;

	private Asn1Encodable value;

	private AttributeTypeAndValue(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		type = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		value = seq.GetObjectAt(1);
	}

	public AttributeTypeAndValue(DerObjectIdentifier type, Asn1Encodable value) {
		this.type = type;
		this.value = value;
	}

	public static AttributeTypeAndValue GetInstance(object o) {
		if (o is AttributeTypeAndValue) {
			return (AttributeTypeAndValue)o;
		}
		else if (o != null) {
			return new AttributeTypeAndValue(Asn1Sequence.GetInstance(o));
		}
		throw new System.ArgumentException("null value in getInstance()");
	}

	public virtual DerObjectIdentifier Type {
		get {
			return type;
		}
	}

	public virtual Asn1Encodable Value {
		get {
			return value;
		}
	}

	/// <summary>
	/// <code>
	/// AttributeTypeAndValue ::= SEQUENCE {
	///           type         OBJECT IDENTIFIER,
	///           value        ANY DEFINED BY type }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(type, value);
	}
}
