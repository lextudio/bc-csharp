namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1InputStream = Org.BouncyCastle.Asn1.Asn1InputStream;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1ParsingException = Org.BouncyCastle.Asn1.Asn1ParsingException;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/*
 * an iso7816Certificate structure.
 * <pre>
 *  Certificate ::= SEQUENCE {
 *      CertificateBody         Iso7816CertificateBody,
 *      signature               DER Application specific
 *  }
 * </pre>
 */
public partial class CVCertificate : Asn1Encodable {
	private CertificateBody certificateBody;

	private byte[] signature;

	private int valid;

	private static int bodyValid = 0x01;

	private static int signValid = 0x02;

	/*
	 * Sets the values of the certificate (body and signature).
	 *
	 * @param appSpe is a ASN1TaggedObject object containing body and signature.
	 * @throws IOException if tags or value are incorrect.
	 */
	private void SetPrivateData(Asn1TaggedObject appSpe) {
		valid = 0;
		if (appSpe.HasTag(IBerTags.APPLICATION, EacTags.CARDHOLDER_CERTIFICATE)) {
			Asn1Sequence content = Asn1Sequence.GetInstance(appSpe.GetBaseUniversal(false, IBerTags.SEQUENCE));
			Enumeration<object> en = content.GetObjects();
			while (en.HasMoreElements()) {
				object obj = en.NextElement();
				if (obj is Asn1TaggedObject) {
					Asn1TaggedObject aSpe = Asn1TaggedObject.GetInstance(obj, IBerTags.APPLICATION);
					switch (aSpe.TagNo) {
					case EacTags.CERTIFICATE_CONTENT_TEMPLATE:
						if (valid != 0) {
							throw new System.IO.IOException("certificate body repeated or out of order");
						}
						certificateBody = CertificateBody.GetInstance(aSpe);
						valid |= bodyValid;
						break;
					case EacTags.STATIC_INTERNAL_AUTHENTIFICATION_ONE_STEP:
						if (valid != bodyValid) {
							throw new System.IO.IOException("signature repeated or out of order");
						}
						signature = Asn1OctetString.GetInstance(aSpe.GetBaseUniversal(false, IBerTags.OCTET_STRING)).GetOctets();
						valid |= signValid;
						break;
					default:
						throw new System.IO.IOException("Invalid tag, not an Iso7816CertificateStructure :" + aSpe.TagNo);
					}
				}
				else {
					throw new System.IO.IOException("Invalid Object, not an Iso7816CertificateStructure");
				}
			}
		}
		else {
			throw new System.IO.IOException("not a CARDHOLDER_CERTIFICATE :" + appSpe.TagNo);
		}
		if (valid != (signValid | bodyValid)) {
			throw new System.IO.IOException("invalid CARDHOLDER_CERTIFICATE :" + appSpe.TagNo);
		}
	}

	/*
	 * Create an iso7816Certificate structure from an ASN1InputStream.
	 *
	 * @param aIS the byte stream to parse.
	 * @throws IOException if there is a problem parsing the data.
	 */
	public CVCertificate(Asn1InputStream aIS) {
		InitFrom(aIS);
	}

	/*
	 * Create an iso7816Certificate structure from a ASN1TaggedObject.
	 *
	 * @param appSpe the ASN1TaggedObject object.
	 * @return the Iso7816CertificateStructure represented by the ASN1TaggedObject object.
	 * @throws IOException if there is a problem parsing the data.
	 */
	private CVCertificate(Asn1TaggedObject appSpe) {
		SetPrivateData(appSpe);
	}

	/*
	 * Create an iso7816Certificate structure from a body and its signature.
	 *
	 * @param body the Iso7816CertificateBody object containing the body.
	 * @param signature   the byte array containing the signature
	 * @throws IOException if there is a problem parsing the data.
	 */
	public CVCertificate(CertificateBody body, byte[] signature) {
		certificateBody = body;
		this.signature = Arrays.Clone(signature);
		// patch remi
		valid |= bodyValid;
		valid |= signValid;
	}

	private void InitFrom(Asn1InputStream aIS) {
		Asn1Object obj;
		while ((obj = aIS.ReadObject()) != null) {
			if (obj is Asn1TaggedObject) {
				SetPrivateData((Asn1TaggedObject)obj);
			}
			else {
				throw new System.IO.IOException("Invalid Input Stream for creating an Iso7816CertificateStructure");
			}
		}
	}

	/*
	 * Create an iso7816Certificate structure from an object.
	 *
	 * @param obj the Object to extract the certificate from.
	 * @return the Iso7816CertificateStructure represented by the byte stream.
	 */
	public static CVCertificate GetInstance(object obj) {
		if (obj is CVCertificate) {
			return (CVCertificate)obj;
		}
		else if (obj != null) {
			try {
				return new CVCertificate(Asn1TaggedObject.GetInstance(obj, IBerTags.APPLICATION));
			}
			catch (System.IO.IOException e) {
				throw new Asn1ParsingException("unable to parse data: " + e.Message, e);
			}
		}
		return null;
	}

	/*
	 * Gives the signature of the whole body. Type of signature is given in
	 * the Iso7816CertificateBody.Iso7816PublicKey.ASN1ObjectIdentifier
	 *
	 * @return the signature of the body.
	 */
	public virtual byte[] GetSignature() {
		return Arrays.Clone(signature);
	}

	/*
	 * Gives the body of the certificate.
	 *
	 * @return the body.
	 */
	public virtual CertificateBody GetBody() {
		return certificateBody;
	}

	/*
	 * @see org.bouncycastle.asn1.ASN1Object#toASN1Primitive()
	 */
	public override Asn1Object ToAsn1Object() {
		DerSequence seq = new DerSequence(certificateBody, EacTagged.Create(EacTags.STATIC_INTERNAL_AUTHENTIFICATION_ONE_STEP, signature));
		return EacTagged.Create(EacTags.CARDHOLDER_CERTIFICATE, seq);
	}

	/*
	 * @return the Holder authorization and role (CVCA, DV, IS).
	 */
	public virtual DerObjectIdentifier GetHolderAuthorization() {
		CertificateHolderAuthorization cha = certificateBody.GetCertificateHolderAuthorization();
		return cha.GetOid();
	}

	/*
	 * @return the date of the certificate generation
	 */
	public virtual PackedDate GetEffectiveDate() {
		return certificateBody.GetCertificateEffectiveDate();
	}

	/*
	 * @return the type of certificate (request or profile)
	 *         value is either Iso7816CertificateBody.profileType
	 *         or Iso7816CertificateBody.requestType. Any other value
	 *         is not valid.
	 */
	public virtual int GetCertificateType() {
		return this.certificateBody.GetCertificateType();
	}

	/*
	 * @return the date of the certificate generation
	 */
	public virtual PackedDate GetExpirationDate() {
		return certificateBody.GetCertificateExpirationDate();
	}

	/*
	 * return a bits field coded on one byte. For signification of the
	 * several bit see Iso7816CertificateHolderAuthorization
	 *
	 * @return role and access rigth
	 * @throws IOException
	 * @see CertificateHolderAuthorization
	 */
	public virtual int GetRole() {
		CertificateHolderAuthorization cha = certificateBody.GetCertificateHolderAuthorization();
		return cha.GetAccessRights();
	}

	/*
	 * @return the Authority Reference field of the certificate
	 * @throws IOException
	 */
	public virtual CertificationAuthorityReference GetAuthorityReference() {
		return certificateBody.GetCertificationAuthorityReference();
	}

	/*
	 * @return the Holder Reference Field of the certificate
	 * @throws IOException
	 */
	public virtual CertificateHolderReference GetHolderReference() {
		return certificateBody.GetCertificateHolderReference();
	}

	/*
	 * @return the bits corresponding to the role intented for the certificate
	 *         See Iso7816CertificateHolderAuthorization static int for values
	 * @throws IOException
	 */
	public virtual int GetHolderAuthorizationRole() {
		int rights = certificateBody.GetCertificateHolderAuthorization().GetAccessRights();
		return rights & 0xC0;
	}

	/*
	 * @return the bits corresponding the authorizations contained in the certificate
	 *         See Iso7816CertificateHolderAuthorization static int for values
	 * @throws IOException
	 */
	public virtual Flags GetHolderAuthorizationRights() {
		return new Flags(certificateBody.GetCertificateHolderAuthorization().GetAccessRights() & 0x1F);
	}
}
