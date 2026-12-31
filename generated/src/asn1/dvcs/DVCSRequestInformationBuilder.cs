namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using GeneralNames = Org.BouncyCastle.Asn1.X509.GeneralNames;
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
public partial class DvcsRequestInformationBuilder {
	private int version = DEFAULT_VERSION;

	private readonly ServiceType service;

	private DvcsRequestInformation initialInfo;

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

	public DvcsRequestInformationBuilder(ServiceType service) {
		this.service = service;
	}

	public DvcsRequestInformationBuilder(DvcsRequestInformation initialInfo) {
		this.initialInfo = initialInfo;
		this.service = initialInfo.Service;
		this.version = initialInfo.GetVersion();
		this.nonce = initialInfo.GetNonce();
		this.requestTime = initialInfo.GetRequestTime();
		this.requester = initialInfo.Requester;
		this.requestPolicy = initialInfo.RequestPolicy;
		this.dvcs = initialInfo.DVCS;
		this.dataLocations = initialInfo.DataLocations;
		this.extensions = initialInfo.GetExtensions();
	}

	public virtual DvcsRequestInformation Build() {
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
		return DvcsRequestInformation.GetInstance(new DerSequence(v));
	}

	public virtual void SetVersion(int version) {
		if (initialInfo != null) {
			throw new System.InvalidOperationException("cannot change version in existing DVCSRequestInformation");
		}
		this.version = version;
	}

	public virtual void SetNonce(BigInteger nonce) {
		// RFC 3029, 9.1: The DVCS MAY modify the fields
		// 'dvcs', 'requester', 'dataLocations', and 'nonce' of the ReqInfo structure
		// RFC 3029, 9.1: The only modification
		// allowed to a 'nonce' is the inclusion of a new field if it was not
		// present, or to concatenate other data to the end (right) of an
		// existing value.
		if (initialInfo != null) {
			if (initialInfo.GetNonce() == null) {
				this.nonce = nonce;
			}
			else {
				byte[] initialBytes = initialInfo.GetNonce().ToByteArray();
				byte[] newBytes = BigIntegers.AsUnsignedByteArray(nonce);
				byte[] nonceBytes = new byte[initialBytes.Length + newBytes.Length];
				JavaSystem.Arraycopy(initialBytes, 0, nonceBytes, 0, initialBytes.Length);
				JavaSystem.Arraycopy(newBytes, 0, nonceBytes, initialBytes.Length, newBytes.Length);
				this.nonce = new BigInteger(nonceBytes);
			}
		}
		this.nonce = nonce;
	}

	public virtual void SetRequestTime(DvcsTime requestTime) {
		if (initialInfo != null) {
			throw new System.InvalidOperationException("cannot change request time in existing DVCSRequestInformation");
		}
		this.requestTime = requestTime;
	}

	public virtual void SetRequester(GeneralName requester) {
		this.SetRequester(new GeneralNames(requester));
	}

	public virtual void SetRequester(GeneralNames requester) {
		// RFC 3029, 9.1: The DVCS MAY modify the fields
		// 'dvcs', 'requester', 'dataLocations', and 'nonce' of the ReqInfo structure
		this.requester = requester;
	}

	public virtual void SetRequestPolicy(PolicyInformation requestPolicy) {
		if (initialInfo != null) {
			throw new System.InvalidOperationException("cannot change request policy in existing DVCSRequestInformation");
		}
		this.requestPolicy = requestPolicy;
	}

	public virtual void SetDVCS(GeneralName dvcs) {
		this.SetDVCS(new GeneralNames(dvcs));
	}

	public virtual void SetDVCS(GeneralNames dvcs) {
		// RFC 3029, 9.1: The DVCS MAY modify the fields
		// 'dvcs', 'requester', 'dataLocations', and 'nonce' of the ReqInfo structure
		this.dvcs = dvcs;
	}

	public virtual void SetDataLocations(GeneralName dataLocation) {
		this.SetDataLocations(new GeneralNames(dataLocation));
	}

	public virtual void SetDataLocations(GeneralNames dataLocations) {
		// RFC 3029, 9.1: The DVCS MAY modify the fields
		// 'dvcs', 'requester', 'dataLocations', and 'nonce' of the ReqInfo structure
		this.dataLocations = dataLocations;
	}

	public virtual void SetExtensions(Extensions extensions) {
		if (initialInfo != null) {
			throw new System.InvalidOperationException("cannot change extensions in existing DVCSRequestInformation");
		}
		this.extensions = extensions;
	}
}
