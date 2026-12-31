namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;

/// <summary>
/// <code>
/// --  Replaces CMC Status Info
/// --
///
/// id-cmc-statusInfoV2 OBJECT IDENTIFIER ::= {id-cmc 25}
///
/// CMCStatusInfoV2 ::= SEQUENCE {
///  cMCStatus             CMCStatus,
///  bodyList              SEQUENCE SIZE (1..MAX) OF BodyPartReference,
///  statusString          UTF8String OPTIONAL,
///  otherStatusInfo             OtherStatusInfo OPTIONAL
/// }
///
/// OtherStatusInfo ::= CHOICE {
///  failInfo              CMCFailInfo,
///  pendInfo              PendInfo,
///  extendedFailInfo      ExtendedFailInfo
/// }
///
/// PendInfo ::= SEQUENCE {
/// pendToken           OCTET STRING,
/// pendTime            GeneralizedTime
/// }
///
/// ExtendedFailInfo ::= SEQUENCE {
/// failInfoOID            OBJECT IDENTIFIER,
/// failInfoValue          ANY DEFINED BY failInfoOID
/// }
/// </code>
/// </summary>
public partial class CmcStatusInfoV2 : Asn1Encodable {
	private readonly CmcStatus cMCStatus;

	private readonly Asn1Sequence bodyList;

	private readonly Asn1utf8String statusString;

	private readonly OtherStatusInfo otherStatusInfo;

	internal CmcStatusInfoV2(CmcStatus cMCStatus, Asn1Sequence bodyList, Asn1utf8String statusString, OtherStatusInfo otherStatusInfo) {
		this.cMCStatus = cMCStatus;
		this.bodyList = bodyList;
		this.statusString = statusString;
		this.otherStatusInfo = otherStatusInfo;
	}

	private CmcStatusInfoV2(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 4) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.cMCStatus = CmcStatus.GetInstance(seq.GetObjectAt(0));
		this.bodyList = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		if (seq.Count > 2) {
			if (seq.Count == 4) {
				this.statusString = Asn1utf8String.GetInstance(seq.GetObjectAt(2));
				this.otherStatusInfo = OtherStatusInfo.GetInstance(seq.GetObjectAt(3));
			}
			else if (seq.GetObjectAt(2) is Asn1utf8String) {
				this.statusString = Asn1utf8String.GetInstance(seq.GetObjectAt(2));
				this.otherStatusInfo = null;
			}
			else {
				this.statusString = null;
				this.otherStatusInfo = OtherStatusInfo.GetInstance(seq.GetObjectAt(2));
			}
		}
		else {
			this.statusString = null;
			this.otherStatusInfo = null;
		}
	}

	public virtual CmcStatus CMCStatus {
		get {
			return cMCStatus;
		}
	}

	/// <remarks>Deprecated. use  getCMCStatus();</remarks>
	public virtual CmcStatus GetcMCStatus() {
		return cMCStatus;
	}

	public virtual BodyPartID[] BodyList {
		get {
			return Utils.ToBodyPartIDArray(bodyList);
		}
	}

	/// <remarks>Deprecated. Use <see cref="CmcStatusInfoV2.StatusStringUTF8"/> instead.</remarks>
	public virtual DerUtf8String StatusString {
		get {
			return null == statusString || statusString is DerUtf8String ? (DerUtf8String)statusString : new DerUtf8String(statusString.String);
		}
	}

	public virtual Asn1utf8String StatusStringUTF8 {
		get {
			return statusString;
		}
	}

	public virtual OtherStatusInfo OtherStatusInfo {
		get {
			return otherStatusInfo;
		}
	}

	public virtual bool HasOtherInfo() {
		return otherStatusInfo != null;
	}

	public static CmcStatusInfoV2 GetInstance(object o) {
		if (o is CmcStatusInfoV2) {
			return (CmcStatusInfoV2)o;
		}
		if (o != null) {
			return new CmcStatusInfoV2(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(cMCStatus);
		v.Add(bodyList);
		if (statusString != null) {
			v.Add(statusString);
		}
		if (otherStatusInfo != null) {
			v.Add(otherStatusInfo);
		}
		return new DerSequence(v);
	}
}
