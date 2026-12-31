namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary><code>GenMsgContent ::= SEQUENCE OF InfoTypeAndValue</code></summary>
public partial class GenMsgContent : Asn1Encodable {
	private readonly Asn1Sequence content;

	private GenMsgContent(Asn1Sequence seq) {
		content = seq;
	}

	public GenMsgContent(InfoTypeAndValue itv) {
		content = new DerSequence(itv);
	}

	public GenMsgContent(InfoTypeAndValue[] itvs) {
		content = new DerSequence(itvs);
	}

	public static GenMsgContent GetInstance(object o) {
		if (o is GenMsgContent) {
			return (GenMsgContent)o;
		}
		if (o != null) {
			return new GenMsgContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual InfoTypeAndValue[] ToInfoTypeAndValueArray() {
		InfoTypeAndValue[] result = new InfoTypeAndValue[content.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = InfoTypeAndValue.GetInstance(content.GetObjectAt(i));
		}
		return result;
	}

	/// <summary>
	/// <code>
	/// GenMsgContent ::= SEQUENCE OF InfoTypeAndValue
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
