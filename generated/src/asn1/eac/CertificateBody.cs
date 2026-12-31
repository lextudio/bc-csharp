namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1InputStream = Org.BouncyCastle.Asn1.Asn1InputStream;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>an Iso7816CertificateBody structure.</summary>
/// <remarks>
/// <code>
///  CertificateBody ::= SEQUENCE {
///      // version of the certificate format. Must be 0 (version 1)
///      CertificateProfileIdentifer         ASN1TaggedObject,
///      // uniquely identifies the issuing CA's signature key pair
///      // contains the iso3166-1 alpha2 encoded country code, the
///      // name of issuer and the sequence number of the key pair.
///      CertificationAuthorityReference        ASN1TaggedObject,
///      // stores the encoded public key
///      PublicKey                            Iso7816PublicKey,
///      // associates the public key contained in the certificate with a unique name
///      // contains the iso3166-1 alpha2 encoded country code, the
///      // name of the holder and the sequence number of the key pair.
///      certificateHolderReference            ASN1TaggedObject,
///      // Encodes the role of the holder (i.e. CVCA, DV, IS) and assigns read/write
///      // access rights to data groups storing sensitive data
///      certificateHolderAuthorization        Iso7816CertificateHolderAuthorization,
///      // the date of the certificate generation
///      CertificateEffectiveDate            ASN1TaggedObject,
///      // the date after which the certificate expires
///      certificateExpirationDate            ASN1TaggedObject
///  }
/// </code>
/// </remarks>
public partial class CertificateBody : Asn1Encodable {
	internal Asn1InputStream seq;

	private Asn1TaggedObject certificateProfileIdentifier;

	// version of the certificate format. Must be 0 (version 1)
	private Asn1TaggedObject certificationAuthorityReference;

	//uniquely identifies the issuing CA's signature key pair
	private PublicKeyDataObject publicKey;

	// stores the encoded public key
	private Asn1TaggedObject certificateHolderReference;

	//associates the public key contained in the certificate with a unique name
	private CertificateHolderAuthorization certificateHolderAuthorization;

	// Encodes the role of the holder (i.e. CVCA, DV, IS) and assigns read/write access rights to data groups storing sensitive data
	private Asn1TaggedObject certificateEffectiveDate;

	// the date of the certificate generation
	private Asn1TaggedObject certificateExpirationDate;

	// the date after which the certificate expires
	private int certificateType = 0;

	// bit field of initialized data. This will tell us if the data are valid.
	private const int CPI = 0x01;

	//certificate Profile Identifier
	private const int CAR = 0x02;

	//certification Authority Reference
	private const int PK = 0x04;

	//public Key
	private const int CHR = 0x08;

	//certificate Holder Reference
	private const int CHA = 0x10;

	//certificate Holder Authorization
	private const int CEfD = 0x20;

	//certificate Effective Date
	private const int CExD = 0x40;

	//certificate Expiration Date
	/// <remarks>Deprecated.</remarks>
	public const int profileType = 0x7f;

	//Profile type Certificate
	private const int profileType_m = 0x7f;

	//Profile type Certificate MUST
	private const int profileType_r = 0x00;

	//Profile type Certificate SHOULD
	/// <remarks>Deprecated.</remarks>
	public const int requestType = 0x0D;

	// Request type Certificate
	private const int requestType_m = 0x0D;

	// Request type Certificate MUST
	private const int requestType_r = 0x02;

	// Request type Certificate SHOULD
	// the body's data objects in the order TR-03110 defines them
	private static readonly int[] FIELD_ORDER = new int[] { EacTags.InterchangeProfile, EacTags.IssuerIdentificationNumber, EacTags.CardholderPublicKeyTemplate, EacTags.CardholderName, EacTags.CertificateHolderAuthorizationTemplate, EacTags.ApplicationEffectiveDate, EacTags.ApplicationExpirationDate };

	private static int FieldIndex(int tagNo) {
		for (int i = 0; i != FIELD_ORDER.Length; i++) {
			if (FIELD_ORDER[i] == tagNo) {
				return i;
			}
		}
		return -1;
	}

	private void SetIso7816CertificateBody(Asn1TaggedObject appSpe) {
		Asn1Sequence content;
		if (appSpe.HasTag(IBerTags.Application, EacTags.CertificateContentTemplate)) {
			content = Asn1Sequence.GetInstance(appSpe.GetBaseUniversal(false, IBerTags.Sequence));
		}
		else {
			throw new System.IO.IOException("Bad tag : not an iso7816 CERTIFICATE_CONTENT_TEMPLATE");
		}
		int lastField = -1;
		for (int i = 0, count = content.Count; i < count; ++i) {
			Asn1TaggedObject aSpe = Asn1TaggedObject.GetInstance(content.GetObjectAt(i), IBerTags.Application);
			int @field = FieldIndex(aSpe.TagNo);
			if (@field >= 0) {
				if (@field <= lastField) {
					throw new System.IO.IOException("tag " + aSpe.TagNo + " repeated or out of order");
				}
				lastField = @field;
			}
			switch (aSpe.TagNo) {
			case EacTags.InterchangeProfile:
				SetCertificateProfileIdentifier(aSpe);
				break;
			case EacTags.IssuerIdentificationNumber:
				SetCertificationAuthorityReference(aSpe);
				break;
			case EacTags.CardholderPublicKeyTemplate:
				SetPublicKey(PublicKeyDataObject.GetInstance(aSpe.GetBaseUniversal(false, IBerTags.Sequence)));
				break;
			case EacTags.CardholderName:
				SetCertificateHolderReference(aSpe);
				break;
			case EacTags.CertificateHolderAuthorizationTemplate:
				SetCertificateHolderAuthorization(new CertificateHolderAuthorization(aSpe));
				break;
			case EacTags.ApplicationEffectiveDate:
				SetCertificateEffectiveDate(aSpe);
				break;
			case EacTags.ApplicationExpirationDate:
				SetCertificateExpirationDate(aSpe);
				break;
			default:
				certificateType = 0;
				throw new System.IO.IOException("Not a valid iso7816 ASN1TaggedObject tag " + aSpe.TagNo);
			}
		}
	}

	/// <summary>builds an Iso7816CertificateBody by settings each parameters.</summary>
	public CertificateBody(Asn1TaggedObject certificateProfileIdentifier, CertificationAuthorityReference certificationAuthorityReference, PublicKeyDataObject publicKey, CertificateHolderReference certificateHolderReference, CertificateHolderAuthorization certificateHolderAuthorization, PackedDate certificateEffectiveDate, PackedDate certificateExpirationDate) {
		SetCertificateProfileIdentifier(certificateProfileIdentifier);
		SetCertificationAuthorityReference(EacTagged.Create(EacTags.IssuerIdentificationNumber, certificationAuthorityReference.Encoded));
		SetPublicKey(publicKey);
		SetCertificateHolderReference(EacTagged.Create(EacTags.CardholderName, certificateHolderReference.Encoded));
		SetCertificateHolderAuthorization(certificateHolderAuthorization);
		SetCertificateEffectiveDate(EacTagged.Create(EacTags.ApplicationEffectiveDate, certificateEffectiveDate.Encoding));
		SetCertificateExpirationDate(EacTagged.Create(EacTags.ApplicationExpirationDate, certificateExpirationDate.Encoding));
	}

	/// <summary>builds an Iso7816CertificateBody with an ASN1InputStream.</summary>
	/// <param name="obj">ASN1TaggedObject containing the whole body.</param>
	/// <remarks>Throws <c>IOException</c> if the body is not valid.</remarks>
	private CertificateBody(Asn1TaggedObject obj) {
		SetIso7816CertificateBody(obj);
	}

	/// <summary>create a profile type Iso7816CertificateBody.</summary>
	/// <returns>return the "profile" type certificate body.</returns>
	/// <remarks>Throws <c>IOException</c> if the ASN1TaggedObject cannot be created.</remarks>
	private Asn1Object ProfileToASN1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(7);
		v.Add(certificateProfileIdentifier);
		v.Add(certificationAuthorityReference);
		v.Add(EacTagged.Create(EacTags.CardholderPublicKeyTemplate, publicKey));
		v.Add(certificateHolderReference);
		v.Add(certificateHolderAuthorization);
		v.Add(certificateEffectiveDate);
		v.Add(certificateExpirationDate);
		return EacTagged.Create(EacTags.CertificateContentTemplate, new DerSequence(v));
	}

	private void SetCertificateProfileIdentifier(Asn1TaggedObject certificateProfileIdentifier) {
		if (certificateProfileIdentifier.HasTag(IBerTags.Application, EacTags.InterchangeProfile)) {
			this.certificateProfileIdentifier = certificateProfileIdentifier;
			certificateType |= CPI;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.INTERCHANGE_PROFILE tag :" + certificateProfileIdentifier.TagNo);
		}
	}

	private void SetCertificateHolderReference(Asn1TaggedObject certificateHolderReference) {
		if (certificateHolderReference.HasTag(IBerTags.Application, EacTags.CardholderName)) {
			this.certificateHolderReference = certificateHolderReference;
			certificateType |= CHR;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.CARDHOLDER_NAME tag");
		}
	}

	/// <summary>set the CertificationAuthorityReference.</summary>
	/// <param name="certificationAuthorityReference">the ASN1TaggedObject containing the CertificationAuthorityReference.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the ASN1TaggedObject is not valid.</remarks>
	private void SetCertificationAuthorityReference(Asn1TaggedObject certificationAuthorityReference) {
		if (certificationAuthorityReference.HasTag(IBerTags.Application, EacTags.IssuerIdentificationNumber)) {
			this.certificationAuthorityReference = certificationAuthorityReference;
			certificateType |= CAR;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.ISSUER_IDENTIFICATION_NUMBER tag");
		}
	}

	/// <summary>set the public Key</summary>
	/// <param name="publicKey">: the ASN1TaggedObject containing the public key</param>
	/// <remarks>Throws <c>java.io.IOException</c></remarks>
	private void SetPublicKey(PublicKeyDataObject publicKey) {
		this.publicKey = PublicKeyDataObject.GetInstance(publicKey);
		this.certificateType |= PK;
	}

	/// <summary>create a request type Iso7816CertificateBody.</summary>
	/// <returns>return the "request" type certificate body.</returns>
	/// <remarks>Throws <c>IOException</c> if the ASN1TaggedObject cannot be created.</remarks>
	private Asn1Object RequestToASN1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(certificateProfileIdentifier);
		if (certificationAuthorityReference != null) {
			v.Add(certificationAuthorityReference);
		}
		v.Add(EacTagged.Create(EacTags.CardholderPublicKeyTemplate, publicKey));
		v.Add(certificateHolderReference);
		return EacTagged.Create(EacTags.CertificateContentTemplate, new DerSequence(v));
	}

	/// <summary>create a "request" or "profile" type Iso7816CertificateBody according to the variables sets.</summary>
	/// <returns>return the ASN1Primitive representing the "request" or "profile" type certificate body.</returns>
	public override Asn1Object ToAsn1Object() {
		try {
			if ((certificateType & ~profileType_r) == profileType_m) {
				return ProfileToASN1Object();
			}
			if ((certificateType & ~requestType_r) == requestType_m) {
				return RequestToASN1Object();
			}
		}
		catch (System.IO.IOException e) {
		}
		return null;
	}

	/// <summary>
	/// gives the type of the certificate (value should be profileType or requestType if all data are set).
	/// </summary>
	/// <returns>the int representing the data already set.</returns>
	public virtual int GetCertificateType() {
		return certificateType;
	}

	/// <summary>Gives an instance of Iso7816CertificateBody taken from Object obj</summary>
	/// <param name="obj">is the Object to extract the certificate body from.</param>
	/// <returns>the Iso7816CertificateBody taken from Object obj.</returns>
	/// <remarks>Throws <c>IOException</c> if object is not valid.</remarks>
	public static CertificateBody GetInstance(object obj) {
		if (obj is CertificateBody) {
			return (CertificateBody)obj;
		}
		else if (obj != null) {
			return new CertificateBody(Asn1TaggedObject.GetInstance(obj, IBerTags.Application));
		}
		return null;
	}

	/// <value>the date of the certificate generation</value>
	public virtual PackedDate CertificateEffectiveDate {
		get {
			if ((this.certificateType & CEfD) == CEfD) {
				return new PackedDate(Asn1OctetString.GetInstance(certificateEffectiveDate.GetBaseUniversal(false, IBerTags.OctetString)).GetOctets());
			}
			return null;
		}
	}

	/// <summary>set the date of the certificate generation</summary>
	/// <param name="ced">ASN1TaggedObject containing the date of the certificate generation</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tag is not Iso7816Tags.APPLICATION_EFFECTIVE_DATE
	/// </remarks>
	private void SetCertificateEffectiveDate(Asn1TaggedObject ced) {
		if (ced.HasTag(IBerTags.Application, EacTags.ApplicationEffectiveDate)) {
			this.certificateEffectiveDate = ced;
			certificateType |= CEfD;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.APPLICATION_EFFECTIVE_DATE tag :" + ced.TagNo);
		}
	}

	/// <value>the date after which the certificate expires</value>
	public virtual PackedDate CertificateExpirationDate {
		get {
			if ((this.certificateType & CExD) == CExD) {
				return new PackedDate(Asn1OctetString.GetInstance(certificateExpirationDate.GetBaseUniversal(false, IBerTags.OctetString)).GetOctets());
			}
			throw new System.IO.IOException("certificate Expiration Date not set");
		}
	}

	/// <summary>set the date after which the certificate expires</summary>
	/// <param name="ced">ASN1TaggedObject containing the date after which the certificate expires</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tag is not Iso7816Tags.APPLICATION_EXPIRATION_DATE
	/// </remarks>
	private void SetCertificateExpirationDate(Asn1TaggedObject ced) {
		if (ced.HasTag(IBerTags.Application, EacTags.ApplicationExpirationDate)) {
			this.certificateExpirationDate = ced;
			certificateType |= CExD;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.APPLICATION_EXPIRATION_DATE tag");
		}
	}

	/// <summary>
	/// the Iso7816CertificateHolderAuthorization encodes the role of the holder
	/// (i.e. CVCA, DV, IS) and assigns read/write access rights to data groups
	/// storing sensitive data. This functions returns the Certificate Holder
	/// Authorization
	/// </summary>
	/// <value>the Iso7816CertificateHolderAuthorization</value>
	public virtual CertificateHolderAuthorization CertificateHolderAuthorization {
		get {
			if ((this.certificateType & CHA) == CHA) {
				return certificateHolderAuthorization;
			}
			throw new System.IO.IOException("Certificate Holder Authorisation not set");
		}
	}

	/// <summary>set the CertificateHolderAuthorization</summary>
	/// <param name="cha">the Certificate Holder Authorization</param>
	private void SetCertificateHolderAuthorization(CertificateHolderAuthorization cha) {
		this.certificateHolderAuthorization = cha;
		certificateType |= CHA;
	}

	/// <summary>
	/// certificateHolderReference : associates the public key contained in the certificate with a unique name
	/// </summary>
	/// <value>the certificateHolderReference.</value>
	public virtual CertificateHolderReference CertificateHolderReference {
		get {
			return new CertificateHolderReference(Asn1OctetString.GetInstance(certificateHolderReference.GetBaseUniversal(false, IBerTags.OctetString)).GetOctets());
		}
	}

	/// <summary>CertificateProfileIdentifier : version of the certificate format. Must be 0 (version 1)</summary>
	/// <value>the CertificateProfileIdentifier</value>
	public virtual Asn1TaggedObject CertificateProfileIdentifier {
		get {
			return certificateProfileIdentifier;
		}
	}

	/// <summary>
	/// get the certificationAuthorityReference
	/// certificationAuthorityReference : uniquely identifies the issuing CA's signature key pair
	/// </summary>
	/// <value>the certificationAuthorityReference</value>
	public virtual CertificationAuthorityReference CertificationAuthorityReference {
		get {
			if ((this.certificateType & CAR) == CAR) {
				return new CertificationAuthorityReference(Asn1OctetString.GetInstance(certificationAuthorityReference.GetBaseUniversal(false, IBerTags.OctetString)).GetOctets());
			}
			throw new System.IO.IOException("Certification authority reference not set");
		}
	}

	/// <returns>the PublicKey</returns>
	public virtual PublicKeyDataObject GetPublicKey() {
		return publicKey;
	}
}
