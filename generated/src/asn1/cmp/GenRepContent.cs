namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class GenRepContent : Asn1Encodable {
	private readonly Asn1Sequence content;

	private GenRepContent(Asn1Sequence seq) {
		content = seq;
	}

	public GenRepContent(InfoTypeAndValue itv) {
		content = new DerSequence(itv);
	}

	public GenRepContent(InfoTypeAndValue[] itvs) {
		content = new DerSequence(itvs);
	}

	public static GenRepContent GetInstance(object o) {
		if (o is GenRepContent) {
			return (GenRepContent)o;
		}
		if (o != null) {
			return new GenRepContent(Asn1Sequence.GetInstance(o));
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
	/// GenRepContent ::= SEQUENCE OF InfoTypeAndValue
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
