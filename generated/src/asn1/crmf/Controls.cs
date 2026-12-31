namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class Controls : Asn1Encodable {
	private Asn1Sequence content;

	private Controls(Asn1Sequence seq) {
		content = seq;
	}

	public Controls(AttributeTypeAndValue atv) {
		content = new DerSequence(atv);
	}

	public Controls(AttributeTypeAndValue[] atvs) {
		content = new DerSequence(atvs);
	}

	public static Controls GetInstance(object o) {
		if (o is Controls) {
			return (Controls)o;
		}
		if (o != null) {
			return new Controls(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AttributeTypeAndValue[] ToAttributeTypeAndValueArray() {
		AttributeTypeAndValue[] result = new AttributeTypeAndValue[content.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = AttributeTypeAndValue.GetInstance(content.GetObjectAt(i));
		}
		return result;
	}

	/// <summary>
	/// <code>
	/// Controls  ::= SEQUENCE SIZE(1..MAX) OF AttributeTypeAndValue
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
