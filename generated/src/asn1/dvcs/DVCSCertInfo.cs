namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DigestInfo = Org.BouncyCastle.Asn1.X509.DigestInfo;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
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
public partial class DvcsCertInfo : Asn1Encodable {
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

	public DvcsCertInfo(DvcsRequestInformation dvReqInfo, DigestInfo messageImprint, DerInteger serialNumber, DvcsTime responseTime) {
		this.dvReqInfo = dvReqInfo;
		this.messageImprint = messageImprint;
		this.serialNumber = serialNumber;
		this.responseTime = responseTime;
	}

	private DvcsCertInfo(Asn1Sequence seq) {
		int i = 0;
		Asn1Encodable x = seq.GetObjectAt(i++);
		try {
			DerInteger encVersion = DerInteger.GetInstance(x);
			this.version = encVersion.IntValueExact;
			x = seq.GetObjectAt(i++);
		}
		catch (System.ArgumentException e) {
		}
		this.dvReqInfo = DvcsRequestInformation.GetInstance(x);
		x = seq.GetObjectAt(i++);
		this.messageImprint = DigestInfo.GetInstance(x);
		x = seq.GetObjectAt(i++);
		this.serialNumber = DerInteger.GetInstance(x);
		x = seq.GetObjectAt(i++);
		this.responseTime = DvcsTime.GetInstance(x);
		// dvStatus [0], policy [1], reqSignature [2] and certs [3], each optional, in that order, then extensions
		int lastTagNo = -1;
		while (i < seq.Count) {
			x = seq.GetObjectAt(i++);
			if (x is Asn1TaggedObject) {
				Asn1TaggedObject t = Asn1TaggedObject.GetInstance(x, IBerTags.ContextSpecific);
				int tagNo = t.TagNo;
				if (tagNo <= lastTagNo) {
					throw new System.ArgumentException("tag [" + tagNo + "] repeated or out of order");
				}
				lastTagNo = tagNo;
				switch (tagNo) {
				case TAG_DV_STATUS:
					this.dvStatus = PkiStatusInfo.GetInstance(t, false);
					break;
				case TAG_POLICY:
					this.policy = PolicyInformation.GetInstance(Asn1Sequence.GetInstance(t, false));
					break;
				case TAG_REQ_SIGNATURE:
					this.reqSignature = Asn1Set.GetInstance(t, false);
					break;
				case TAG_CERTS:
					this.certs = Asn1Sequence.GetInstance(t, false);
					break;
				default:
					throw new System.ArgumentException("unknown tag encountered: " + tagNo);
				}
				continue;
			}
			this.extensions = Extensions.GetInstance(x);
			if (i != seq.Count) {
				throw new System.ArgumentException("unexpected element at position " + i);
			}
		}
	}

	public static DvcsCertInfo GetInstance(object obj) {
		if (obj is DvcsCertInfo) {
			return (DvcsCertInfo)obj;
		}
		else if (obj != null) {
			return new DvcsCertInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static DvcsCertInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public override Asn1Object ToAsn1Object() {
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
		return new DerSequence(v);
	}

	public override string ToString() {
		StringBuilder s = new StringBuilder();
		s.Append("DVCSCertInfo {\n");
		if (version != DEFAULT_VERSION) {
			s.Append("version: " + version + "\n");
		}
		s.Append("dvReqInfo: " + dvReqInfo + "\n");
		s.Append("messageImprint: " + messageImprint + "\n");
		s.Append("serialNumber: " + serialNumber + "\n");
		s.Append("responseTime: " + responseTime + "\n");
		if (dvStatus != null) {
			s.Append("dvStatus: " + dvStatus + "\n");
		}
		if (policy != null) {
			s.Append("policy: " + policy + "\n");
		}
		if (reqSignature != null) {
			s.Append("reqSignature: " + reqSignature + "\n");
		}
		if (certs != null) {
			s.Append("certs: " + certs + "\n");
		}
		if (extensions != null) {
			s.Append("extensions: " + extensions + "\n");
		}
		s.Append("}\n");
		return s.ToString();
	}

	public virtual int Version {
		get {
			return version;
		}
	}

	private void SetVersion(int version) {
		this.version = version;
	}

	public virtual DvcsRequestInformation DvReqInfo {
		get {
			return dvReqInfo;
		}
	}

	private void SetDvReqInfo(DvcsRequestInformation dvReqInfo) {
		this.dvReqInfo = dvReqInfo;
	}

	public virtual DigestInfo MessageImprint {
		get {
			return messageImprint;
		}
	}

	private void SetMessageImprint(DigestInfo messageImprint) {
		this.messageImprint = messageImprint;
	}

	public virtual DerInteger SerialNumber {
		get {
			return serialNumber;
		}
	}

	public virtual DvcsTime ResponseTime {
		get {
			return responseTime;
		}
	}

	public virtual PkiStatusInfo DvStatus {
		get {
			return dvStatus;
		}
	}

	public virtual PolicyInformation Policy {
		get {
			return policy;
		}
	}

	public virtual Asn1Set ReqSignature {
		get {
			return reqSignature;
		}
	}

	public virtual TargetEtcChain[] Certs {
		get {
			if (certs != null) {
				return TargetEtcChain.ArrayFromSequence(certs);
			}
			return null;
		}
	}

	public virtual Extensions GetExtensions() {
		return extensions;
	}
}
