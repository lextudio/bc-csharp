namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1UtcTime = Org.BouncyCastle.Asn1.Asn1UtcTime;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>Generator for Version 3 TBSCertificateStructures.</summary>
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
///      issuerUniqueID    [ 1 ] IMPLICIT UniqueIdentifier OPTIONAL,
///      subjectUniqueID   [ 2 ] IMPLICIT UniqueIdentifier OPTIONAL,
///      extensions        [ 3 ] Extensions OPTIONAL
///      }
/// </code>
/// </remarks>
public partial class V3TbsCertificateGenerator {
	private static readonly DerTaggedObject VERSION = new DerTaggedObject(true, 0, DerInteger.Two);

	internal DerInteger serialNumber;

	internal AlgorithmIdentifier signature;

	internal X500Name issuer;

	internal Validity validity;

	internal Time startDate;

	internal Time endDate;

	internal X500Name subject;

	internal SubjectPublicKeyInfo subjectPublicKeyInfo;

	internal Extensions extensions;

	private bool altNamePresentAndCritical;

	private DerBitString issuerUniqueID;

	private DerBitString subjectUniqueID;

	public V3TbsCertificateGenerator() {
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

	/// <remarks>Deprecated. use X500Name method</remarks>
	public virtual void SetSubject(global::Org.BouncyCastle.Asn1.X509.X509Name subject) {
		X500Name subject_ = X500Name.GetInstance(subject);
		this.subject = subject_;
	}

	public virtual void SetIssuerUniqueID(DerBitString uniqueID) {
		this.issuerUniqueID = uniqueID;
	}

	public virtual void SetSubjectUniqueID(DerBitString uniqueID) {
		this.subjectUniqueID = uniqueID;
	}

	public virtual void SetSubjectPublicKeyInfo(SubjectPublicKeyInfo pubKeyInfo) {
		this.subjectPublicKeyInfo = pubKeyInfo;
	}

	public virtual void SetExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		Extensions extensions_ = Extensions.GetInstance(extensions);
		this.extensions = extensions_;
		if (extensions_ != null) {
			Extension altName = extensions_.GetExtension(Extension.subjectAlternativeName);
			if (altName != null && altName.Critical) {
				altNamePresentAndCritical = true;
			}
		}
	}

	public virtual Asn1Sequence GeneratePreTbsCertificate() {
		if (signature != null) {
			throw new System.InvalidOperationException("signature field should not be set in PreTBSCertificate");
		}
		if ((serialNumber == null) || (issuer == null) || (validity == null && (startDate == null || endDate == null)) || (subject == null && !altNamePresentAndCritical) || (subjectPublicKeyInfo == null)) {
			throw new System.InvalidOperationException("Not all mandatory fields set in V3 TBScertificate generator");
		}
		if (issuer.Size() == 0) {
			throw new System.InvalidOperationException("issuer is an empty distinguished name");
		}
		Asn1EncodableVector v = new Asn1EncodableVector(9);
		v.Add(VERSION);
		v.Add(serialNumber);
		// No signature
		v.Add(issuer);
		v.Add(validity != null ? validity : new Validity(startDate, endDate));
		v.Add(subject != null ? subject : X500Name.GetInstance(new DerSequence()));
		v.Add(subjectPublicKeyInfo);
		if (issuerUniqueID != null) {
			v.Add(new DerTaggedObject(false, 1, issuerUniqueID));
		}
		if (subjectUniqueID != null) {
			v.Add(new DerTaggedObject(false, 2, subjectUniqueID));
		}
		if (extensions != null) {
			v.Add(new DerTaggedObject(true, 3, extensions));
		}
		return new DerSequence(v);
	}

	public virtual TbsCertificateStructure GenerateTbsCertificate() {
		if ((serialNumber == null) || (signature == null) || (issuer == null) || (validity == null && (startDate == null || endDate == null)) || (subject == null && !altNamePresentAndCritical) || (subjectPublicKeyInfo == null)) {
			throw new System.InvalidOperationException("Not all mandatory fields set in V3 TBScertificate generator");
		}
		if (issuer.Size() == 0) {
			throw new System.InvalidOperationException("issuer is an empty distinguished name");
		}
		return new TbsCertificateStructure(DerInteger.Two, serialNumber, signature, global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuer), validity != null ? validity : new Validity(startDate, endDate), global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(subject != null ? subject : X500Name.GetInstance(new DerSequence())), subjectPublicKeyInfo, issuerUniqueID, subjectUniqueID, global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(extensions));
	}
}
