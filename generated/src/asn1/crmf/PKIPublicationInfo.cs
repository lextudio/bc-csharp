namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// PKIPublicationInfo ::= SEQUENCE {
///                  action     INTEGER {
///                                 dontPublish (0),
///                                 pleasePublish (1) },
///                  pubInfos  SEQUENCE SIZE (1..MAX) OF SinglePubInfo OPTIONAL }
/// -- pubInfos MUST NOT be present if action is "dontPublish"
/// -- (if action is "pleasePublish" and pubInfos is omitted,
/// -- "dontCare" is assumed)
/// </code>
/// </summary>
public partial class PkiPublicationInfo : Asn1Encodable {
	public static readonly DerInteger DontPublish = DerInteger.Zero;

	public static readonly DerInteger PleasePublish = DerInteger.One;

	private DerInteger action;

	private Asn1Sequence pubInfos;

	private PkiPublicationInfo(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		action = DerInteger.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			pubInfos = CheckPubInfos(action, Asn1Sequence.GetInstance(seq.GetObjectAt(1)));
		}
	}

	public PkiPublicationInfo(BigInteger action) : this(new DerInteger(action)) {
	}

	public PkiPublicationInfo(DerInteger action) {
		this.action = action;
	}

	/// <summary>Constructor with a single pubInfo, assumes pleasePublish as the action.</summary>
	/// <param name="pubInfo">the pubInfo to be published (can be null if don't care is required).</param>
	public PkiPublicationInfo(SinglePubInfo pubInfo) : this(pubInfo != null ? new SinglePubInfo[] { pubInfo } : (SinglePubInfo[])(null)) {
	}

	/// <summary>Constructor with multiple pubInfo, assumes pleasePublish as the action.</summary>
	/// <param name="pubInfos">the pubInfos to be published (can be null if don't care is required).</param>
	public PkiPublicationInfo(SinglePubInfo[] pubInfos) {
		this.action = PleasePublish;
		if (pubInfos != null) {
			this.pubInfos = CheckPubInfos(this.action, new DerSequence(pubInfos));
		}
		else {
			this.pubInfos = null;
		}
	}

	/// <summary>
	/// RFC 4211 sec. 6.3: pubInfos MUST NOT be present if action is dontPublish, and the field is
	/// SEQUENCE SIZE (1..MAX), so a present one carries at least one SinglePubInfo. "Don't care" is
	/// an absent pubInfos with the pleasePublish action, not an empty or contradictory one.
	/// </summary>
	private static Asn1Sequence CheckPubInfos(DerInteger action, Asn1Sequence pubInfos) {
		if (DontPublish.Equals(action)) {
			throw new System.ArgumentException("pubInfos must be absent if action is dontPublish");
		}
		if (pubInfos.Count == 0) {
			throw new System.ArgumentException("pubInfos must contain at least one SinglePubInfo");
		}
		return pubInfos;
	}

	public static PkiPublicationInfo GetInstance(object o) {
		if (o is PkiPublicationInfo) {
			return (PkiPublicationInfo)o;
		}
		if (o != null) {
			return new PkiPublicationInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerInteger Action {
		get {
			return action;
		}
	}

	public virtual SinglePubInfo[] PubInfos {
		get {
			if (pubInfos == null) {
				return null;
			}
			SinglePubInfo[] results = new SinglePubInfo[pubInfos.Count];
			for (int i = 0; i != results.Length; i++) {
				results[i] = SinglePubInfo.GetInstance(pubInfos.GetObjectAt(i));
			}
			return results;
		}
	}

	/// <summary>Return the primitive representation of PKIPublicationInfo.</summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(action);
		if (pubInfos != null) {
			v.Add(pubInfos);
		}
		return new DerSequence(v);
	}
}
