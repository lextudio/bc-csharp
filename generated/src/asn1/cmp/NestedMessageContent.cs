namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;

/// <summary>NestedMessageContent ::= PKIMessages</summary>
public partial class NestedMessageContent : PkiMessages {
	public NestedMessageContent(PkiMessage msg) : base(msg) {
	}

	public NestedMessageContent(PkiMessage[] msgs) : base(msgs) {
	}

	public NestedMessageContent(Asn1Sequence seq) : base(seq) {
	}

	public static NestedMessageContent GetInstance(object o) {
		if (o is NestedMessageContent) {
			return (NestedMessageContent)o;
		}
		if (o != null) {
			return new NestedMessageContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}
}
