namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DigestInfo = Org.BouncyCastle.Asn1.X509.DigestInfo;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using PkiStatusInfo = Org.BouncyCastle.Asn1.Cmp.PkiStatusInfo;
using PolicyInformation = Org.BouncyCastle.Asn1.X509.PolicyInformation;

/// <summary>
/// <code>
///     DVCSCertInfo::= SEQUENCE  {
///         version             Integer DEFAULT 1 ,
///         dvReqInfo           DVCSRequestInformation,
///         messageImprint      DigestInfo,
///         serialNumber        Integer,
///         responseTime        DVCSTime,
///         dvStatus            [0] PKIStatusInfo OPTIONAL,
///         policy              [1] PolicyInformation OPTIONAL,
///         reqSignature        [2] SignerInfos  OPTIONAL,
///         certs               [3] SEQUENCE SIZE (1..MAX) OF
///                                 TargetEtcChain OPTIONAL,
///         extensions          Extensions OPTIONAL
///     }
/// </code>
/// </summary>
public partial class DvcsCertInfoBuilder {
	private int version = DEFAULT_VERSION;

	private DvcsRequestInformation dvReqInfo;

	private DigestInfo messageImprint;

	private DerInteger serialNumber;

	private DvcsTime responseTime;

	private PkiStatusInfo dvStatus;

	private PolicyInformation policy;

	private Asn1Set reqSignature;

	private Asn1Sequence certs;

	private Extensions extensions;

	private const int DEFAULT_VERSION = 1;

	private const int TAG_DV_STATUS = 0;

	private const int TAG_POLICY = 1;

	private const int TAG_REQ_SIGNATURE = 2;

	private const int TAG_CERTS = 3;

	public DvcsCertInfoBuilder(DvcsRequestInformation dvReqInfo, DigestInfo messageImprint, DerInteger serialNumber, DvcsTime responseTime) {
		this.dvReqInfo = dvReqInfo;
		this.messageImprint = messageImprint;
		this.serialNumber = serialNumber;
		this.responseTime = responseTime;
	}

	public virtual DvcsCertInfo Build() {
		Asn1EncodableVector v = new Asn1EncodableVector(10);
		if (version != DEFAULT_VERSION) {
			v.Add(DerInteger.ValueOf(version));
		}
		v.Add(dvReqInfo);
		v.Add(messageImprint);
		v.Add(serialNumber);
		v.Add(responseTime);
		if (dvStatus != null) {
			v.Add(new DerTaggedObject(false, TAG_DV_STATUS, dvStatus));
		}
		if (policy != null) {
			v.Add(new DerTaggedObject(false, TAG_POLICY, policy));
		}
		if (reqSignature != null) {
			v.Add(new DerTaggedObject(false, TAG_REQ_SIGNATURE, reqSignature));
		}
		if (certs != null) {
			v.Add(new DerTaggedObject(false, TAG_CERTS, certs));
		}
		if (extensions != null) {
			v.Add(extensions);
		}
		return DvcsCertInfo.GetInstance(new DerSequence(v));
	}

	public virtual void SetVersion(int version) {
		this.version = version;
	}

	public virtual void SetDvReqInfo(DvcsRequestInformation dvReqInfo) {
		this.dvReqInfo = dvReqInfo;
	}

	public virtual void SetMessageImprint(DigestInfo messageImprint) {
		this.messageImprint = messageImprint;
	}

	public virtual void SetSerialNumber(DerInteger serialNumber) {
		this.serialNumber = serialNumber;
	}

	public virtual void SetResponseTime(DvcsTime responseTime) {
		this.responseTime = responseTime;
	}

	public virtual void SetDvStatus(PkiStatusInfo dvStatus) {
		this.dvStatus = dvStatus;
	}

	public virtual void SetPolicy(PolicyInformation policy) {
		this.policy = policy;
	}

	public virtual void SetReqSignature(Asn1Set reqSignature) {
		this.reqSignature = reqSignature;
	}

	public virtual void SetCerts(TargetEtcChain[] certs) {
		this.certs = new DerSequence(certs);
	}

	public virtual void SetExtensions(Extensions extensions) {
		this.extensions = extensions;
	}
}
