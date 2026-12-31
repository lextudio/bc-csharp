namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1UtcTime = Org.BouncyCastle.Asn1.Asn1UtcTime;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>Generator for Version 2 TBSCertList structures.</summary>
/// <remarks>
/// <code>
///  TBSCertList  ::=  SEQUENCE  {
///       version                 Version OPTIONAL,
///                                    -- if present, shall be v2
///       signature               AlgorithmIdentifier,
///       issuer                  Name,
///       thisUpdate              Time,
///       nextUpdate              Time OPTIONAL,
///       revokedCertificates     SEQUENCE OF SEQUENCE  {
///            userCertificate         CertificateSerialNumber,
///            revocationDate          Time,
///            crlEntryExtensions      Extensions OPTIONAL
///                                          -- if present, shall be v2
///                                 }  OPTIONAL,
///       crlExtensions           [0]  EXPLICIT Extensions OPTIONAL
///                                          -- if present, shall be v2
///                                 }
/// </code>
///
/// Note: This class may be subject to change
/// </remarks>
public partial class V2TbsCertListGenerator {
	private DerInteger version = DerInteger.One;

	private AlgorithmIdentifier signature;

	private X500Name issuer;

	private Time thisUpdate;

	private Time nextUpdate = null;

	private Extensions extensions = null;

	private Asn1EncodableVector crlentries = new Asn1EncodableVector();

	private static readonly Asn1Sequence[] reasons;

	public V2TbsCertListGenerator() {
	}

	public virtual void SetSignature(AlgorithmIdentifier signature) {
		this.signature = signature;
	}

	public virtual void SetIssuer(global::Org.BouncyCastle.Asn1.X509.X509Name issuer) {
		X500Name issuer_ = X500Name.GetInstance(issuer);
		this.issuer = issuer_;
	}

	public virtual void SetThisUpdate(Asn1UtcTime thisUpdate) {
		this.thisUpdate = new Time(thisUpdate);
	}

	public virtual void SetNextUpdate(Asn1UtcTime nextUpdate) {
		this.nextUpdate = new Time(nextUpdate);
	}

	public virtual void SetThisUpdate(Time thisUpdate) {
		this.thisUpdate = thisUpdate;
	}

	public virtual void SetNextUpdate(Time nextUpdate) {
		this.nextUpdate = nextUpdate;
	}

	public virtual void AddCrlEntry(Asn1Sequence crlEntry) {
		crlentries.Add(crlEntry);
	}

	public virtual void AddCrlEntry(DerInteger userCertificate, Asn1UtcTime revocationDate, int reason) {
		AddCrlEntry(userCertificate, new Time(revocationDate), reason);
	}

	public virtual void AddCrlEntry(DerInteger userCertificate, Time revocationDate, int reason) {
		AddCrlEntry(userCertificate, revocationDate, reason, null);
	}

	public virtual void AddCrlEntry(DerInteger userCertificate, Time revocationDate, int reason, Asn1GeneralizedTime invalidityDate) {
		if (reason != 0) {
			Asn1EncodableVector v = new Asn1EncodableVector(2);
			if (reason < reasons.Length) {
				if (reason < 0) {
					throw new System.ArgumentException("invalid reason value: " + reason);
				}
				v.Add(reasons[reason]);
			}
			else {
				v.Add(CreateReasonExtension(reason));
			}
			if (invalidityDate != null) {
				v.Add(CreateInvalidityDateExtension(invalidityDate));
			}
			InternalAddCRLEntry(userCertificate, revocationDate, new DerSequence(v));
		}
		else if (invalidityDate != null) {
			InternalAddCRLEntry(userCertificate, revocationDate, new DerSequence(CreateInvalidityDateExtension(invalidityDate)));
		}
		else {
			AddCrlEntry(userCertificate, revocationDate, global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(null));
		}
	}

	private void InternalAddCRLEntry(DerInteger userCertificate, Time revocationDate, Asn1Sequence extensions) {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(userCertificate);
		v.Add(revocationDate);
		if (extensions != null) {
			v.Add(extensions);
		}
		AddCrlEntry(new DerSequence(v));
	}

	public virtual void AddCrlEntry(DerInteger userCertificate, Time revocationDate, global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		Extensions extensions_ = Extensions.GetInstance(extensions);
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(userCertificate);
		v.Add(revocationDate);
		if (extensions_ != null) {
			v.Add(extensions_);
		}
		AddCrlEntry(new DerSequence(v));
	}

	public virtual void SetExtensions(Extensions extensions) {
		this.extensions = extensions;
	}

	public virtual TbsCertificateList GenerateTbsCertList() {
		if ((signature == null) || (issuer == null) || (thisUpdate == null)) {
			throw new System.InvalidOperationException("not all mandatory fields set in V2 TBSCertList generator");
		}
		if (issuer.Size() == 0) {
			throw new System.InvalidOperationException("issuer is an empty distinguished name");
		}
		return new TbsCertificateList(GenerateTBSCertStructure());
	}

	public virtual Asn1Sequence GeneratePreTbsCertList() {
		if (signature != null) {
			throw new System.InvalidOperationException("signature should not be set in PreTBSCertList generator");
		}
		if ((issuer == null) || (thisUpdate == null)) {
			throw new System.InvalidOperationException("not all mandatory fields set in V2 PreTBSCertList generator");
		}
		if (issuer.Size() == 0) {
			throw new System.InvalidOperationException("issuer is an empty distinguished name");
		}
		return GenerateTBSCertStructure();
	}

	private Asn1Sequence GenerateTBSCertStructure() {
		Asn1EncodableVector v = new Asn1EncodableVector(7);
		v.Add(version);
		if (signature != null) {
			v.Add(signature);
		}
		v.Add(issuer);
		v.Add(thisUpdate);
		if (nextUpdate != null) {
			v.Add(nextUpdate);
		}
		// Add CRLEntries if they exist
		if (crlentries.Count != 0) {
			v.Add(new DerSequence(crlentries));
		}
		if (extensions != null) {
			v.Add(new DerTaggedObject(0, extensions));
		}
		return new DerSequence(v);
	}

	private static Asn1Sequence CreateReasonExtension(int reasonCode) {
		CrlReason crlReason = CrlReason.Lookup(reasonCode);
		try {
			return new DerSequence(Extension.reasonCode, new DerOctetString(crlReason.GetEncoded()));
		}
		catch (System.IO.IOException e) {
			throw new System.ArgumentException("error encoding reason: " + Strings.Of(e));
		}
	}

	private static Asn1Sequence CreateInvalidityDateExtension(Asn1GeneralizedTime invalidityDate) {
		try {
			return new DerSequence(Extension.invalidityDate, new DerOctetString(invalidityDate.GetEncoded()));
		}
		catch (System.IO.IOException e) {
			throw new System.ArgumentException("error encoding reason: " + Strings.Of(e));
		}
	}

	static V2TbsCertListGenerator() {
		{
			reasons = new Asn1Sequence[11];
			reasons[0] = CreateReasonExtension(CrlReason.Unspecified);
			reasons[1] = CreateReasonExtension(CrlReason.KeyCompromise);
			reasons[2] = CreateReasonExtension(CrlReason.CACompromise);
			reasons[3] = CreateReasonExtension(CrlReason.AffiliationChanged);
			reasons[4] = CreateReasonExtension(CrlReason.Superseded);
			reasons[5] = CreateReasonExtension(CrlReason.CessationOfOperation);
			reasons[6] = CreateReasonExtension(CrlReason.CertificateHold);
			reasons[7] = CreateReasonExtension(7);
			// 7 -> unknown
			reasons[8] = CreateReasonExtension(CrlReason.RemoveFromCrl);
			reasons[9] = CreateReasonExtension(CrlReason.PrivilegeWithdrawn);
			reasons[10] = CreateReasonExtension(CrlReason.AACompromise);
		}
	}
}
