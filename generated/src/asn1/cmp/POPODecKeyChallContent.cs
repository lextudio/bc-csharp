namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// POPODecKeyChallContent ::= SEQUENCE OF Challenge
/// -- One Challenge per encryption key certification request (in the
/// -- same order as these requests appear in CertReqMessages).
/// </summary>
public partial class PopoDecKeyChallContent : Asn1Encodable {
	private readonly Asn1Sequence content;

	private PopoDecKeyChallContent(Asn1Sequence seq) {
		content = seq;
	}

	public PopoDecKeyChallContent(params Challenge[] challenges) {
		content = new DerSequence(challenges);
	}

	public static PopoDecKeyChallContent GetInstance(object o) {
		if (o is PopoDecKeyChallContent) {
			return (PopoDecKeyChallContent)o;
		}
		if (o != null) {
			return new PopoDecKeyChallContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual Challenge[] ToChallengeArray() {
		Challenge[] result = new Challenge[content.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = Challenge.GetInstance(content.GetObjectAt(i));
		}
		return result;
	}

	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
