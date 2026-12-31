namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using ContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <code>
///     DVCSTime ::= CHOICE  {
///         genTime                      GeneralizedTime,
///         timeStampToken               ContentInfo
///     }
/// </code>
/// </summary>
public partial class DvcsTime : Asn1Encodable, IAsn1Choice {
	private readonly Asn1GeneralizedTime genTime;

	private readonly ContentInfo timeStampToken;

	// constructors:
	public DvcsTime(Date time) : this(new Asn1GeneralizedTime(Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(time))) {
	}

	public DvcsTime(Asn1GeneralizedTime genTime) {
		this.genTime = genTime;
		this.timeStampToken = null;
	}

	public DvcsTime(ContentInfo timeStampToken) {
		this.genTime = null;
		this.timeStampToken = timeStampToken;
	}

	public static DvcsTime GetInstance(object obj) {
		if (obj is DvcsTime) {
			return (DvcsTime)obj;
		}
		else if (obj is Asn1GeneralizedTime) {
			return new DvcsTime(Asn1GeneralizedTime.GetInstance(obj));
		}
		else if (obj != null) {
			return new DvcsTime(ContentInfo.GetInstance(obj));
		}
		return null;
	}

	public static DvcsTime GetInstance(Asn1TaggedObject obj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(Asn1TaggedObject.GetContextInstance(obj).ExplicitBaseObject);
		// must be explicitly tagged
	}

	// selectors:
	public virtual Asn1GeneralizedTime GenTime {
		get {
			return genTime;
		}
	}

	public virtual ContentInfo TimeStampToken {
		get {
			return timeStampToken;
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (genTime != null) {
			return genTime;
		}
		else {
			return timeStampToken.ToAsn1Object();
		}
	}

	public override string ToString() {
		if (genTime != null) {
			return genTime.ToString();
		}
		else {
			return timeStampToken.ToString();
		}
	}
}
