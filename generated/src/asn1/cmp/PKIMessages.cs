namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>PKIMessages ::= SEQUENCE SIZE (1..MAX) OF PKIMessage</summary>
public partial class PkiMessages : Asn1Encodable {
	private readonly Asn1Sequence content;

	protected PkiMessages(Asn1Sequence seq) {
		content = seq;
	}

	public PkiMessages(PkiMessage msg) {
		content = new DerSequence(msg);
	}

	public PkiMessages(PkiMessage[] msgs) {
		content = new DerSequence(msgs);
	}

	public static PkiMessages GetInstance(object o) {
		if (o is PkiMessages) {
			return (PkiMessages)o;
		}
		if (o != null) {
			return new PkiMessages(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual PkiMessage[] ToPkiMessageArray() {
		PkiMessage[] result = new PkiMessage[content.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = PkiMessage.GetInstance(content.GetObjectAt(i));
		}
		return result;
	}

	/// <summary>
	/// <code>
	/// PKIMessages ::= SEQUENCE SIZE (1..MAX) OF PKIMessage
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
