namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

public partial class PopoDecKeyRespContent : Asn1Encodable {
	private readonly Asn1Sequence content;

	private PopoDecKeyRespContent(Asn1Sequence seq) {
		content = seq;
	}

	public static PopoDecKeyRespContent GetInstance(object o) {
		if (o is PopoDecKeyRespContent) {
			return (PopoDecKeyRespContent)o;
		}
		if (o != null) {
			return new PopoDecKeyRespContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerInteger[] ToASN1IntegerArray() {
		DerInteger[] result = new DerInteger[content.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = DerInteger.GetInstance(content.GetObjectAt(i));
		}
		return result;
	}

	/// <summary>
	/// <code>
	/// POPODecKeyRespContent ::= SEQUENCE OF INTEGER
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
