namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;

public partial class CmcStatusInfoBuilder {
	private readonly CmcStatus cMCStatus;

	private readonly Asn1Sequence bodyList;

	private Asn1utf8String statusString;

	private CmcStatusInfo.OtherInfo otherInfo;

	public CmcStatusInfoBuilder(CmcStatus cMCStatus, BodyPartID bodyPartID) {
		this.cMCStatus = cMCStatus;
		this.bodyList = new DerSequence(bodyPartID);
	}

	public CmcStatusInfoBuilder(CmcStatus cMCStatus, BodyPartID[] bodyList) {
		this.cMCStatus = cMCStatus;
		this.bodyList = new DerSequence(bodyList);
	}

	public virtual CmcStatusInfoBuilder SetStatusString(string statusString) {
		this.statusString = new DerUtf8String(statusString);
		return this;
	}

	public virtual CmcStatusInfoBuilder SetOtherInfo(CmcFailInfo failInfo) {
		this.otherInfo = new CmcStatusInfo.OtherInfo(failInfo);
		return this;
	}

	public virtual CmcStatusInfoBuilder SetOtherInfo(PendInfo pendInfo) {
		this.otherInfo = new CmcStatusInfo.OtherInfo(pendInfo);
		return this;
	}

	public virtual CmcStatusInfo Build() {
		return new CmcStatusInfo(cMCStatus, bodyList, statusString, otherInfo);
	}
}
