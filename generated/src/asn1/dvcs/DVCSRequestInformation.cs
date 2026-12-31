namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using GeneralNames = Org.BouncyCastle.Asn1.X509.GeneralNames;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using PolicyInformation = Org.BouncyCastle.Asn1.X509.PolicyInformation;

/// <summary>
/// <code>
///     DVCSRequestInformation ::= SEQUENCE  {
///         version                      INTEGER DEFAULT 1 ,
///         service                      ServiceType,
///         nonce                        Nonce OPTIONAL,
///         requestTime                  DVCSTime OPTIONAL,
///         requester                    [0] GeneralNames OPTIONAL,
///         requestPolicy                [1] PolicyInformation OPTIONAL,
///         dvcs                         [2] GeneralNames OPTIONAL,
///         dataLocations                [3] GeneralNames OPTIONAL,
///         extensions                   [4] IMPLICIT Extensions OPTIONAL
///     }
/// </code>
/// </summary>
public partial class DvcsRequestInformation : Asn1Encodable {
	private int version = DEFAULT_VERSION;

	private ServiceType service;

	private BigInteger nonce;

	private DvcsTime requestTime;

	private GeneralNames requester;

	private PolicyInformation requestPolicy;

	private GeneralNames dvcs;

	private GeneralNames dataLocations;

	private Extensions extensions;

	private const int DEFAULT_VERSION = 1;

	private const int TAG_REQUESTER = 0;

	private const int TAG_REQUEST_POLICY = 1;

	private const int TAG_DVCS = 2;

	private const int TAG_DATA_LOCATIONS = 3;

	private const int TAG_EXTENSIONS = 4;

	private DvcsRequestInformation(Asn1Sequence seq) {
		int i = 0;
		if (seq.GetObjectAt(0) is DerInteger) {
			DerInteger encVersion = DerInteger.GetInstance(seq.GetObjectAt(i++));
			this.version = encVersion.IntValueExact;
		}
		else {
			this.version = 1;
		}
		this.service = ServiceType.GetInstance(seq.GetObjectAt(i++));
		// nonce and requestTime, then requester [0] .. extensions [4], each optional, in that order
		if (i < seq.Count && seq.GetObjectAt(i) is DerInteger) {
			this.nonce = DerInteger.GetInstance(seq.GetObjectAt(i++)).Value;
		}
		if (i < seq.Count && !(seq.GetObjectAt(i) is Asn1TaggedObject)) {
			this.requestTime = DvcsTime.GetInstance(seq.GetObjectAt(i++));
		}
		int lastTagNo = -1;
		while (i < seq.Count) {
			Asn1TaggedObject t = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i++), IBerTags.ContextSpecific);
			int tagNo = t.TagNo;
			if (tagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tagNo + "] repeated or out of order");
			}
			lastTagNo = tagNo;
			switch (tagNo) {
			case TAG_REQUESTER:
				this.requester = GeneralNames.GetInstance(t, false);
				break;
			case TAG_REQUEST_POLICY:
				this.requestPolicy = PolicyInformation.GetInstance(Asn1Sequence.GetInstance(t, false));
				break;
			case TAG_DVCS:
				this.dvcs = GeneralNames.GetInstance(t, false);
				break;
			case TAG_DATA_LOCATIONS:
				this.dataLocations = GeneralNames.GetInstance(t, false);
				break;
			case TAG_EXTENSIONS:
				this.extensions = Extensions.GetInstance(t, false);
				break;
			default:
				throw new System.ArgumentException("unknown tag number encountered: " + tagNo);
			}
		}
	}

	public static DvcsRequestInformation GetInstance(object obj) {
		if (obj is DvcsRequestInformation) {
			return (DvcsRequestInformation)obj;
		}
		else if (obj != null) {
			return new DvcsRequestInformation(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static DvcsRequestInformation GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(9);
		if (version != DEFAULT_VERSION) {
			v.Add(DerInteger.ValueOf(version));
		}
		v.Add(service);
		if (nonce != null) {
			v.Add(new DerInteger(nonce));
		}
		if (requestTime != null) {
			v.Add(requestTime);
		}
		int[] tags = new int[] { TAG_REQUESTER, TAG_REQUEST_POLICY, TAG_DVCS, TAG_DATA_LOCATIONS, TAG_EXTENSIONS };
		Asn1Encodable[] taggedObjects = new Asn1Encodable[] { requester, requestPolicy, dvcs, dataLocations, extensions };
		for (int i = 0; i < tags.Length; i++) {
			int tag = tags[i];
			Asn1Encodable taggedObject = taggedObjects[i];
			if (taggedObject != null) {
				v.Add(new DerTaggedObject(false, tag, taggedObject));
			}
		}
		return new DerSequence(v);
	}

	public override string ToString() {
		StringBuilder s = new StringBuilder();
		s.Append("DVCSRequestInformation {\n");
		if (version != DEFAULT_VERSION) {
			s.Append("version: " + version + "\n");
		}
		s.Append("service: " + service + "\n");
		if (nonce != null) {
			s.Append("nonce: " + nonce + "\n");
		}
		if (requestTime != null) {
			s.Append("requestTime: " + requestTime + "\n");
		}
		if (requester != null) {
			s.Append("requester: " + requester + "\n");
		}
		if (requestPolicy != null) {
			s.Append("requestPolicy: " + requestPolicy + "\n");
		}
		if (dvcs != null) {
			s.Append("dvcs: " + dvcs + "\n");
		}
		if (dataLocations != null) {
			s.Append("dataLocations: " + dataLocations + "\n");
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

	public virtual ServiceType Service {
		get {
			return service;
		}
	}

	public virtual BigInteger Nonce {
		get {
			return nonce;
		}
	}

	public virtual DvcsTime RequestTime {
		get {
			return requestTime;
		}
	}

	public virtual GeneralNames Requester {
		get {
			return requester;
		}
	}

	public virtual PolicyInformation RequestPolicy {
		get {
			return requestPolicy;
		}
	}

	public virtual GeneralNames DVCS {
		get {
			return dvcs;
		}
	}

	public virtual GeneralNames DataLocations {
		get {
			return dataLocations;
		}
	}

	public virtual Extensions GetExtensions() {
		return extensions;
	}
}
