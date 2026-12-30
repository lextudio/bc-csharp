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

/*
 * an Iso7816CertificateBody structure.
 * <pre>
 *  CertificateBody ::= SEQUENCE {
 *      // version of the certificate format. Must be 0 (version 1)
 *      CertificateProfileIdentifer         ASN1TaggedObject,
 *      // uniquely identifies the issuing CA's signature key pair
 *      // contains the iso3166-1 alpha2 encoded country code, the
 *      // name of issuer and the sequence number of the key pair.
 *      CertificationAuthorityReference        ASN1TaggedObject,
 *      // stores the encoded public key
 *      PublicKey                            Iso7816PublicKey,
 *      // associates the public key contained in the certificate with a unique name
 *      // contains the iso3166-1 alpha2 encoded country code, the
 *      // name of the holder and the sequence number of the key pair.
 *      certificateHolderReference            ASN1TaggedObject,
 *      // Encodes the role of the holder (i.e. CVCA, DV, IS) and assigns read/write
 *      // access rights to data groups storing sensitive data
 *      certificateHolderAuthorization        Iso7816CertificateHolderAuthorization,
 *      // the date of the certificate generation
 *      CertificateEffectiveDate            ASN1TaggedObject,
 *      // the date after which the certificate expires
 *      certificateExpirationDate            ASN1TaggedObject
 *  }
 * </pre>
 */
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
	/* @deprecated */
	public const int profileType = 0x7f;

	//Profile type Certificate
	private const int profileType_m = 0x7f;

	//Profile type Certificate MUST
	private const int profileType_r = 0x00;

	//Profile type Certificate SHOULD
	/* @deprecated */
	public const int requestType = 0x0D;

	// Request type Certificate
	private const int requestType_m = 0x0D;

	// Request type Certificate MUST
	private const int requestType_r = 0x02;

	// Request type Certificate SHOULD
	// the body's data objects in the order TR-03110 defines them
	private static readonly int[] FIELD_ORDER = new int[] { EacTags.INTERCHANGE_PROFILE, EacTags.ISSUER_IDENTIFICATION_NUMBER, EacTags.CARDHOLDER_PUBLIC_KEY_TEMPLATE, EacTags.CARDHOLDER_NAME, EacTags.CERTIFICATE_HOLDER_AUTHORIZATION_TEMPLATE, EacTags.APPLICATION_EFFECTIVE_DATE, EacTags.APPLICATION_EXPIRATION_DATE };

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
		if (appSpe.HasTag(IBerTags.APPLICATION, EacTags.CERTIFICATE_CONTENT_TEMPLATE)) {
			content = Asn1Sequence.GetInstance(appSpe.GetBaseUniversal(false, IBerTags.SEQUENCE));
		}
		else {
			throw new System.IO.IOException("Bad tag : not an iso7816 CERTIFICATE_CONTENT_TEMPLATE");
		}
		int lastField = -1;
		for (int i = 0, count = content.Count; i < count; ++i) {
			Asn1TaggedObject aSpe = Asn1TaggedObject.GetInstance(content.GetObjectAt(i), IBerTags.APPLICATION);
			int @field = FieldIndex(aSpe.TagNo);
			if (@field >= 0) {
				if (@field <= lastField) {
					throw new System.IO.IOException("tag " + aSpe.TagNo + " repeated or out of order");
				}
				lastField = @field;
			}
			switch (aSpe.TagNo) {
			case EacTags.INTERCHANGE_PROFILE:
				SetCertificateProfileIdentifier(aSpe);
				break;
			case EacTags.ISSUER_IDENTIFICATION_NUMBER:
				SetCertificationAuthorityReference(aSpe);
				break;
			case EacTags.CARDHOLDER_PUBLIC_KEY_TEMPLATE:
				SetPublicKey(PublicKeyDataObject.GetInstance(aSpe.GetBaseUniversal(false, IBerTags.SEQUENCE)));
				break;
			case EacTags.CARDHOLDER_NAME:
				SetCertificateHolderReference(aSpe);
				break;
			case EacTags.CERTIFICATE_HOLDER_AUTHORIZATION_TEMPLATE:
				SetCertificateHolderAuthorization(new CertificateHolderAuthorization(aSpe));
				break;
			case EacTags.APPLICATION_EFFECTIVE_DATE:
				SetCertificateEffectiveDate(aSpe);
				break;
			case EacTags.APPLICATION_EXPIRATION_DATE:
				SetCertificateExpirationDate(aSpe);
				break;
			default:
				certificateType = 0;
				throw new System.IO.IOException("Not a valid iso7816 ASN1TaggedObject tag " + aSpe.TagNo);
			}
		}
	}

	/*
	 * builds an Iso7816CertificateBody by settings each parameters.
	 *
	 * @param certificateProfileIdentifier
	 * @param certificationAuthorityReference
	 *
	 * @param publicKey
	 * @param certificateHolderReference
	 * @param certificateHolderAuthorization
	 * @param certificateEffectiveDate
	 * @param certificateExpirationDate
	 */
	public CertificateBody(Asn1TaggedObject certificateProfileIdentifier, CertificationAuthorityReference certificationAuthorityReference, PublicKeyDataObject publicKey, CertificateHolderReference certificateHolderReference, CertificateHolderAuthorization certificateHolderAuthorization, PackedDate certificateEffectiveDate, PackedDate certificateExpirationDate) {
		SetCertificateProfileIdentifier(certificateProfileIdentifier);
		SetCertificationAuthorityReference(EacTagged.Create(EacTags.ISSUER_IDENTIFICATION_NUMBER, certificationAuthorityReference.GetEncoded()));
		SetPublicKey(publicKey);
		SetCertificateHolderReference(EacTagged.Create(EacTags.CARDHOLDER_NAME, certificateHolderReference.GetEncoded()));
		SetCertificateHolderAuthorization(certificateHolderAuthorization);
		SetCertificateEffectiveDate(EacTagged.Create(EacTags.APPLICATION_EFFECTIVE_DATE, certificateEffectiveDate.GetEncoding()));
		SetCertificateExpirationDate(EacTagged.Create(EacTags.APPLICATION_EXPIRATION_DATE, certificateExpirationDate.GetEncoding()));
	}

	/*
	 * builds an Iso7816CertificateBody with an ASN1InputStream.
	 *
	 * @param obj ASN1TaggedObject containing the whole body.
	 * @throws IOException if the body is not valid.
	 */
	private CertificateBody(Asn1TaggedObject obj) {
		SetIso7816CertificateBody(obj);
	}

	/*
	 * create a profile type Iso7816CertificateBody.
	 *
	 * @return return the "profile" type certificate body.
	 * @throws IOException if the ASN1TaggedObject cannot be created.
	 */
	private Asn1Object ProfileToASN1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(7);
		v.Add(certificateProfileIdentifier);
		v.Add(certificationAuthorityReference);
		v.Add(EacTagged.Create(EacTags.CARDHOLDER_PUBLIC_KEY_TEMPLATE, publicKey));
		v.Add(certificateHolderReference);
		v.Add(certificateHolderAuthorization);
		v.Add(certificateEffectiveDate);
		v.Add(certificateExpirationDate);
		return EacTagged.Create(EacTags.CERTIFICATE_CONTENT_TEMPLATE, new DerSequence(v));
	}

	private void SetCertificateProfileIdentifier(Asn1TaggedObject certificateProfileIdentifier) {
		if (certificateProfileIdentifier.HasTag(IBerTags.APPLICATION, EacTags.INTERCHANGE_PROFILE)) {
			this.certificateProfileIdentifier = certificateProfileIdentifier;
			certificateType |= CPI;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.INTERCHANGE_PROFILE tag :" + certificateProfileIdentifier.TagNo);
		}
	}

	private void SetCertificateHolderReference(Asn1TaggedObject certificateHolderReference) {
		if (certificateHolderReference.HasTag(IBerTags.APPLICATION, EacTags.CARDHOLDER_NAME)) {
			this.certificateHolderReference = certificateHolderReference;
			certificateType |= CHR;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.CARDHOLDER_NAME tag");
		}
	}

	/*
	 * set the CertificationAuthorityReference.
	 *
	 * @param certificationAuthorityReference
	 *         the ASN1TaggedObject containing the CertificationAuthorityReference.
	 * @throws IllegalArgumentException if the ASN1TaggedObject is not valid.
	 */
	private void SetCertificationAuthorityReference(Asn1TaggedObject certificationAuthorityReference) {
		if (certificationAuthorityReference.HasTag(IBerTags.APPLICATION, EacTags.ISSUER_IDENTIFICATION_NUMBER)) {
			this.certificationAuthorityReference = certificationAuthorityReference;
			certificateType |= CAR;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.ISSUER_IDENTIFICATION_NUMBER tag");
		}
	}

	/*
	 * set the public Key
	 *
	 * @param publicKey : the ASN1TaggedObject containing the public key
	 * @throws java.io.IOException
	 */
	private void SetPublicKey(PublicKeyDataObject publicKey) {
		this.publicKey = PublicKeyDataObject.GetInstance(publicKey);
		this.certificateType |= PK;
	}

	/*
	 * create a request type Iso7816CertificateBody.
	 *
	 * @return return the "request" type certificate body.
	 * @throws IOException if the ASN1TaggedObject cannot be created.
	 */
	private Asn1Object RequestToASN1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(certificateProfileIdentifier);
		if (certificationAuthorityReference != null) {
			v.Add(certificationAuthorityReference);
		}
		v.Add(EacTagged.Create(EacTags.CARDHOLDER_PUBLIC_KEY_TEMPLATE, publicKey));
		v.Add(certificateHolderReference);
		return EacTagged.Create(EacTags.CERTIFICATE_CONTENT_TEMPLATE, new DerSequence(v));
	}

	/*
	 * create a "request" or "profile" type Iso7816CertificateBody according to the variables sets.
	 *
	 * @return return the ASN1Primitive representing the "request" or "profile" type certificate body.
	 */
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

	/*
	 * gives the type of the certificate (value should be profileType or requestType if all data are set).
	 *
	 * @return the int representing the data already set.
	 */
	public virtual int GetCertificateType() {
		return certificateType;
	}

	/*
	 * Gives an instance of Iso7816CertificateBody taken from Object obj
	 *
	 * @param obj is the Object to extract the certificate body from.
	 * @return the Iso7816CertificateBody taken from Object obj.
	 * @throws IOException if object is not valid.
	 */
	public static CertificateBody GetInstance(object obj) {
		if (obj is CertificateBody) {
			return (CertificateBody)obj;
		}
		else if (obj != null) {
			return new CertificateBody(Asn1TaggedObject.GetInstance(obj, IBerTags.APPLICATION));
		}
		return null;
	}

	/*
	 * @return the date of the certificate generation
	 */
	public virtual PackedDate GetCertificateEffectiveDate() {
		if ((this.certificateType & CEfD) == CEfD) {
			return new PackedDate(Asn1OctetString.GetInstance(certificateEffectiveDate.GetBaseUniversal(false, IBerTags.OCTET_STRING)).GetOctets());
		}
		return null;
	}

	/*
	 * set the date of the certificate generation
	 *
	 * @param ced ASN1TaggedObject containing the date of the certificate generation
	 * @throws IllegalArgumentException if the tag is not Iso7816Tags.APPLICATION_EFFECTIVE_DATE
	 */
	private void SetCertificateEffectiveDate(Asn1TaggedObject ced) {
		if (ced.HasTag(IBerTags.APPLICATION, EacTags.APPLICATION_EFFECTIVE_DATE)) {
			this.certificateEffectiveDate = ced;
			certificateType |= CEfD;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.APPLICATION_EFFECTIVE_DATE tag :" + ced.TagNo);
		}
	}

	/*
	 * @return the date after which the certificate expires
	 */
	public virtual PackedDate GetCertificateExpirationDate() {
		if ((this.certificateType & CExD) == CExD) {
			return new PackedDate(Asn1OctetString.GetInstance(certificateExpirationDate.GetBaseUniversal(false, IBerTags.OCTET_STRING)).GetOctets());
		}
		throw new System.IO.IOException("certificate Expiration Date not set");
	}

	/*
	 * set the date after which the certificate expires
	 *
	 * @param ced ASN1TaggedObject containing the date after which the certificate expires
	 * @throws IllegalArgumentException if the tag is not Iso7816Tags.APPLICATION_EXPIRATION_DATE
	 */
	private void SetCertificateExpirationDate(Asn1TaggedObject ced) {
		if (ced.HasTag(IBerTags.APPLICATION, EacTags.APPLICATION_EXPIRATION_DATE)) {
			this.certificateExpirationDate = ced;
			certificateType |= CExD;
		}
		else {
			throw new System.ArgumentException("Not an Iso7816Tags.APPLICATION_EXPIRATION_DATE tag");
		}
	}

	/*
	 * the Iso7816CertificateHolderAuthorization encodes the role of the holder
	 * (i.e. CVCA, DV, IS) and assigns read/write access rights to data groups
	 * storing sensitive data. This functions returns the Certificate Holder
	 * Authorization
	 *
	 * @return the Iso7816CertificateHolderAuthorization
	 */
	public virtual CertificateHolderAuthorization GetCertificateHolderAuthorization() {
		if ((this.certificateType & CHA) == CHA) {
			return certificateHolderAuthorization;
		}
		throw new System.IO.IOException("Certificate Holder Authorisation not set");
	}

	/*
	 * set the CertificateHolderAuthorization
	 *
	 * @param cha the Certificate Holder Authorization
	 */
	private void SetCertificateHolderAuthorization(CertificateHolderAuthorization cha) {
		this.certificateHolderAuthorization = cha;
		certificateType |= CHA;
	}

	/*
	 * certificateHolderReference : associates the public key contained in the certificate with a unique name
	 *
	 * @return the certificateHolderReference.
	 */
	public virtual CertificateHolderReference GetCertificateHolderReference() {
		return new CertificateHolderReference(Asn1OctetString.GetInstance(certificateHolderReference.GetBaseUniversal(false, IBerTags.OCTET_STRING)).GetOctets());
	}

	/*
	 * CertificateProfileIdentifier : version of the certificate format. Must be 0 (version 1)
	 *
	 * @return the CertificateProfileIdentifier
	 */
	public virtual Asn1TaggedObject GetCertificateProfileIdentifier() {
		return certificateProfileIdentifier;
	}

	/*
	 * get the certificationAuthorityReference
	 * certificationAuthorityReference : uniquely identifies the issuing CA's signature key pair
	 *
	 * @return the certificationAuthorityReference
	 */
	public virtual CertificationAuthorityReference GetCertificationAuthorityReference() {
		if ((this.certificateType & CAR) == CAR) {
			return new CertificationAuthorityReference(Asn1OctetString.GetInstance(certificationAuthorityReference.GetBaseUniversal(false, IBerTags.OCTET_STRING)).GetOctets());
		}
		throw new System.IO.IOException("Certification authority reference not set");
	}

	/*
	 * @return the PublicKey
	 */
	public virtual PublicKeyDataObject GetPublicKey() {
		return publicKey;
	}
}
