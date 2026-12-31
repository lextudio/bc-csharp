namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using ContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using PkiStatusInfo = Org.BouncyCastle.Asn1.Cmp.PkiStatusInfo;

public partial class TimeStampResp : Asn1Encodable {
	internal PkiStatusInfo pkiStatusInfo;

	internal ContentInfo timeStampToken;

	public static TimeStampResp GetInstance(object o) {
		if (o is TimeStampResp) {
			return (TimeStampResp)o;
		}
		else if (o != null) {
			return new TimeStampResp(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private TimeStampResp(Asn1Sequence seq) {
		Enumeration<object> e = seq.Objects;
		if (!e.HasMoreElements()) {
			throw new System.ArgumentException("sequence too short to be a TimeStampResp");
		}
		// status
		pkiStatusInfo = PkiStatusInfo.GetInstance(e.NextElement());
		if (e.HasMoreElements()) {
			timeStampToken = ContentInfo.GetInstance(e.NextElement());
		}
		if (e.HasMoreElements()) {
			throw new System.ArgumentException("unexpected element after timeStampToken");
		}
	}

	public TimeStampResp(PkiStatusInfo pkiStatusInfo, ContentInfo timeStampToken) {
		this.pkiStatusInfo = pkiStatusInfo;
		this.timeStampToken = timeStampToken;
	}

	public virtual PkiStatusInfo Status {
		get {
			return pkiStatusInfo;
		}
	}

	public virtual ContentInfo TimeStampToken {
		get {
			return timeStampToken;
		}
	}

	/// <summary>
	/// <code>
	/// TimeStampResp ::= SEQUENCE  {
	///   status                  PKIStatusInfo,
	///   timeStampToken          TimeStampToken     OPTIONAL  }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(pkiStatusInfo);
		if (timeStampToken != null) {
			v.Add(timeStampToken);
		}
		return new DerSequence(v);
	}
}
