namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <code>
/// -- Used to return status state in a response
///
/// id-cmc-statusInfo OBJECT IDENTIFIER ::= {id-cmc 1}
///
/// CMCStatusInfo ::= SEQUENCE {
///     cMCStatus       CMCStatus,
///     bodyList        SEQUENCE SIZE (1..MAX) OF BodyPartID,
///     statusString    UTF8String OPTIONAL,
///     otherInfo        CHOICE {
///       failInfo         CMCFailInfo,
///       pendInfo         PendInfo } OPTIONAL
/// }
/// </code>
/// </summary>
public partial class CmcStatusInfo : Asn1Encodable {
	private readonly CmcStatus cMCStatus;

	private readonly Asn1Sequence bodyList;

	private readonly Asn1utf8String statusString;

	private readonly CmcStatusInfo.OtherInfo otherInfo;

	internal CmcStatusInfo(CmcStatus cMCStatus, Asn1Sequence bodyList, Asn1utf8String statusString, CmcStatusInfo.OtherInfo otherInfo) {
		this.cMCStatus = cMCStatus;
		this.bodyList = bodyList;
		this.statusString = statusString;
		this.otherInfo = otherInfo;
	}

	private CmcStatusInfo(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 4) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.cMCStatus = CmcStatus.GetInstance(seq.GetObjectAt(0));
		this.bodyList = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		if (seq.Count > 3) {
			this.statusString = Asn1utf8String.GetInstance(seq.GetObjectAt(2));
			this.otherInfo = CmcStatusInfo.OtherInfo.GetInstance(seq.GetObjectAt(3));
		}
		else if (seq.Count > 2) {
			if (seq.GetObjectAt(2) is Asn1utf8String) {
				this.statusString = Asn1utf8String.GetInstance(seq.GetObjectAt(2));
				this.otherInfo = null;
			}
			else {
				this.statusString = null;
				this.otherInfo = CmcStatusInfo.OtherInfo.GetInstance(seq.GetObjectAt(2));
			}
		}
		else {
			this.statusString = null;
			this.otherInfo = null;
		}
	}

	public static CmcStatusInfo GetInstance(object o) {
		if (o is CmcStatusInfo) {
			return (CmcStatusInfo)o;
		}
		if (o != null) {
			return new CmcStatusInfo(Asn1Sequence.GetInstance(o));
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
		if (otherInfo != null) {
			v.Add(otherInfo);
		}
		return new DerSequence(v);
	}

	public virtual CmcStatus CMCStatus {
		get {
			return cMCStatus;
		}
	}

	public virtual BodyPartID[] BodyList {
		get {
			return Utils.ToBodyPartIDArray(bodyList);
		}
	}

	/// <remarks>Deprecated. Use <see cref="CmcStatusInfo.StatusStringUTF8"/> instead.</remarks>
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

	public virtual bool HasOtherInfo() {
		return otherInfo != null;
	}

	public virtual CmcStatusInfo.OtherInfo GetOtherInfo() {
		return otherInfo;
	}

	/// <summary>Other info implements the choice component of CMCStatusInfo.</summary>
	public partial class OtherInfo : Asn1Encodable, IAsn1Choice {
		internal readonly CmcFailInfo failInfo;

		internal readonly PendInfo pendInfo;

		internal static CmcStatusInfo.OtherInfo GetInstance(object obj) {
			if (obj is CmcStatusInfo.OtherInfo) {
				return (CmcStatusInfo.OtherInfo)obj;
			}
			if (obj is Asn1Encodable) {
				Asn1Encodable asn1Value = ((Asn1Encodable)obj).ToAsn1Object();
				if (asn1Value is DerInteger) {
					return new CmcStatusInfo.OtherInfo(CmcFailInfo.GetInstance(asn1Value));
				}
				else if (asn1Value is Asn1Sequence) {
					return new CmcStatusInfo.OtherInfo(PendInfo.GetInstance(asn1Value));
				}
			}
			throw new System.ArgumentException("unknown object in getInstance(): " + obj.GetType().GetName());
		}

		internal OtherInfo(CmcFailInfo failInfo) : this(failInfo, null) {
		}

		internal OtherInfo(PendInfo pendInfo) : this(null, pendInfo) {
		}

		internal OtherInfo(CmcFailInfo failInfo, PendInfo pendInfo) {
			this.failInfo = failInfo;
			this.pendInfo = pendInfo;
		}

		public virtual bool IsFailInfo {
			get {
				return failInfo != null;
			}
		}

		public override Asn1Object ToAsn1Object() {
			if (pendInfo != null) {
				return pendInfo.ToAsn1Object();
			}
			return failInfo.ToAsn1Object();
		}
	}
}
