namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1UtcTime = Org.BouncyCastle.Asn1.Asn1UtcTime;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>Generator for Version 1 TBSCertificateStructures.</summary>
/// <remarks>
/// <code>
/// TBSCertificate ::= SEQUENCE {
///      version          [ 0 ]  Version DEFAULT v1(0),
///      serialNumber            CertificateSerialNumber,
///      signature               AlgorithmIdentifier,
///      issuer                  Name,
///      validity                Validity,
///      subject                 Name,
///      subjectPublicKeyInfo    SubjectPublicKeyInfo,
///      }
/// </code>
/// </remarks>
public partial class V1TbsCertificateGenerator {
	internal DerTaggedObject version = new DerTaggedObject(true, 0, DerInteger.Zero);

	internal DerInteger serialNumber;

	internal AlgorithmIdentifier signature;

	internal X500Name issuer;

	internal Validity validity;

	internal Time startDate;

	internal Time endDate;

	internal X500Name subject;

	internal SubjectPublicKeyInfo subjectPublicKeyInfo;

	public V1TbsCertificateGenerator() {
	}

	public virtual void SetSerialNumber(DerInteger serialNumber) {
		this.serialNumber = serialNumber;
	}

	public virtual void SetSignature(AlgorithmIdentifier signature) {
		this.signature = signature;
	}

	/// <remarks>Deprecated. use X500Name method</remarks>
	public virtual void SetIssuer(global::Org.BouncyCastle.Asn1.X509.X509Name issuer) {
		X500Name issuer_ = X500Name.GetInstance(issuer);
		this.issuer = issuer_;
	}

	public virtual void SetValidity(Validity validity) {
		this.validity = validity;
		this.startDate = null;
		this.endDate = null;
	}

	public virtual void SetStartDate(Time startDate) {
		this.validity = null;
		this.startDate = startDate;
	}

	public virtual void SetStartDate(Asn1UtcTime startDate) {
		SetStartDate(new Time(startDate));
	}

	public virtual void SetEndDate(Time endDate) {
		this.validity = null;
		this.endDate = endDate;
	}

	public virtual void SetEndDate(Asn1UtcTime endDate) {
		SetEndDate(new Time(endDate));
	}

	public virtual void SetSubject(global::Org.BouncyCastle.Asn1.X509.X509Name subject) {
		X500Name subject_ = X500Name.GetInstance(subject);
		this.subject = subject_;
	}

	public virtual void SetSubjectPublicKeyInfo(SubjectPublicKeyInfo pubKeyInfo) {
		this.subjectPublicKeyInfo = pubKeyInfo;
	}

	public virtual TbsCertificateStructure GenerateTbsCertificate() {
		if ((serialNumber == null) || (signature == null) || (issuer == null) || (validity == null && (startDate == null || endDate == null)) || (subject == null) || (subjectPublicKeyInfo == null)) {
			throw new System.InvalidOperationException("not all mandatory fields set in V1 TBScertificate generator");
		}
		if (issuer.Size() == 0) {
			throw new System.InvalidOperationException("issuer is an empty distinguished name");
		}
		return new TbsCertificateStructure(DerInteger.Zero, serialNumber, signature, global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuer), validity != null ? validity : new Validity(startDate, endDate), global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(subject), subjectPublicKeyInfo, null, null, global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(null));
	}
}
