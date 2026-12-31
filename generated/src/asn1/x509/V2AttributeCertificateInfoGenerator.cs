namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerSet = Org.BouncyCastle.Asn1.DerSet;

/// <summary>Generator for Version 2 AttributeCertificateInfo</summary>
/// <remarks>
/// <code>
/// AttributeCertificateInfo ::= SEQUENCE {
///       version              AttCertVersion -- version is v2,
///       holder               Holder,
///       issuer               AttCertIssuer,
///       signature            AlgorithmIdentifier,
///       serialNumber         CertificateSerialNumber,
///       attrCertValidityPeriod   AttCertValidityPeriod,
///       attributes           SEQUENCE OF Attribute,
///       issuerUniqueID       UniqueIdentifier OPTIONAL,
///       extensions           Extensions OPTIONAL
/// }
/// </code>
/// </remarks>
public partial class V2AttributeCertificateInfoGenerator {
	private DerInteger version;

	private Holder holder;

	private AttCertIssuer issuer;

	private AlgorithmIdentifier signature;

	private DerInteger serialNumber;

	private Asn1EncodableVector attributes;

	private DerBitString issuerUniqueID;

	private Extensions extensions;

	// Note: validity period start/end dates stored directly
	//private AttCertValidityPeriod attrCertValidityPeriod;
	private Asn1GeneralizedTime startDate;

	private Asn1GeneralizedTime endDate;

	public V2AttributeCertificateInfoGenerator() {
		this.version = DerInteger.One;
		this.attributes = new Asn1EncodableVector();
	}

	public virtual void SetHolder(Holder holder) {
		this.holder = holder;
	}

	public virtual void AddAttribute(string oid, Asn1Encodable value) {
		attributes.Add(new AttributeX509(new DerObjectIdentifier(oid), new DerSet(value)));
	}

	public virtual void AddAttribute(AttributeX509 attribute) {
		attributes.Add(attribute);
	}

	public virtual void SetSerialNumber(DerInteger serialNumber) {
		this.serialNumber = serialNumber;
	}

	public virtual void SetSignature(AlgorithmIdentifier signature) {
		this.signature = signature;
	}

	public virtual void SetIssuer(AttCertIssuer issuer) {
		this.issuer = issuer;
	}

	public virtual void SetStartDate(Asn1GeneralizedTime startDate) {
		this.startDate = startDate;
	}

	public virtual void SetEndDate(Asn1GeneralizedTime endDate) {
		this.endDate = endDate;
	}

	public virtual void SetIssuerUniqueID(DerBitString issuerUniqueID) {
		this.issuerUniqueID = issuerUniqueID;
	}

	/// <remarks>Deprecated. use method taking Extensions</remarks>
	public virtual void SetExtensions(X509Extensions extensions) {
		this.extensions = Extensions.GetInstance(extensions.ToAsn1Object());
	}

	public virtual void SetExtensions(Extensions extensions) {
		this.extensions = extensions;
	}

	public virtual AttributeCertificateInfo GenerateAttributeCertificateInfo() {
		if ((serialNumber == null) || (signature == null) || (issuer == null) || (startDate == null) || (endDate == null) || (holder == null) || (attributes == null)) {
			throw new System.InvalidOperationException("not all mandatory fields set in V2 AttributeCertificateInfo generator");
		}
		if (AttributeCertificateInfo.IsEmptyIssuer(issuer)) {
			throw new System.InvalidOperationException("issuer is empty");
		}
		Asn1EncodableVector v = new Asn1EncodableVector(9);
		v.Add(version);
		v.Add(holder);
		v.Add(issuer);
		v.Add(signature);
		v.Add(serialNumber);
		//
		// before and after dates => AttCertValidityPeriod
		//
		AttCertValidityPeriod validity = new AttCertValidityPeriod(startDate, endDate);
		v.Add(validity);
		// Attributes
		v.Add(new DerSequence(attributes));
		if (issuerUniqueID != null) {
			v.Add(issuerUniqueID);
		}
		if (extensions != null) {
			v.Add(extensions);
		}
		return AttributeCertificateInfo.GetInstance(new DerSequence(v));
	}
}
