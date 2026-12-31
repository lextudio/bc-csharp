namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// PendInfo ::= SEQUENCE {
///    pendToken        OCTET STRING,
///    pendTime         GeneralizedTime
/// }
/// </code>
/// </summary>
public partial class PendInfo : Asn1Encodable {
	private readonly byte[] pendToken;

	private readonly Asn1GeneralizedTime pendTime;

	public PendInfo(byte[] pendToken, Asn1GeneralizedTime pendTime) {
		this.pendToken = Arrays.Clone(pendToken);
		this.pendTime = pendTime;
	}

	private PendInfo(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.pendToken = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets());
		this.pendTime = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(1));
	}

	public static PendInfo GetInstance(object o) {
		if (o is PendInfo) {
			return (PendInfo)o;
		}
		if (o != null) {
			return new PendInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(new DerOctetString(pendToken), pendTime);
	}

	public virtual byte[] PendToken {
		get {
			return Arrays.Clone(pendToken);
		}
	}

	public virtual Asn1GeneralizedTime PendTime {
		get {
			return pendTime;
		}
	}
}
