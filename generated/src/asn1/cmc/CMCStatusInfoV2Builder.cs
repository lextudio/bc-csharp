namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;

public partial class CmcStatusInfoV2Builder {
	private readonly CmcStatus cMCStatus;

	private readonly Asn1Sequence bodyList;

	private Asn1utf8String statusString;

	private OtherStatusInfo otherInfo;

	public CmcStatusInfoV2Builder(CmcStatus cMCStatus, BodyPartID bodyPartID) {
		this.cMCStatus = cMCStatus;
		this.bodyList = new DerSequence(bodyPartID);
	}

	public CmcStatusInfoV2Builder(CmcStatus cMCStatus, BodyPartID[] bodyList) {
		this.cMCStatus = cMCStatus;
		this.bodyList = new DerSequence(bodyList);
	}

	public virtual CmcStatusInfoV2Builder SetStatusString(string statusString) {
		this.statusString = new DerUtf8String(statusString);
		return this;
	}

	public virtual CmcStatusInfoV2Builder SetOtherInfo(CmcFailInfo failInfo) {
		this.otherInfo = new OtherStatusInfo(failInfo);
		return this;
	}

	public virtual CmcStatusInfoV2Builder SetOtherInfo(ExtendedFailInfo extendedFailInfo) {
		this.otherInfo = new OtherStatusInfo(extendedFailInfo);
		return this;
	}

	public virtual CmcStatusInfoV2Builder SetOtherInfo(PendInfo pendInfo) {
		this.otherInfo = new OtherStatusInfo(pendInfo);
		return this;
	}

	public virtual CmcStatusInfoV2 Build() {
		return new CmcStatusInfoV2(cMCStatus, bodyList, statusString, otherInfo);
	}
}
