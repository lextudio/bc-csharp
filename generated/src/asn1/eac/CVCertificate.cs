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

/// <summary>an iso7816Certificate structure.</summary>
/// <remarks>
/// <code>
///  Certificate ::= SEQUENCE {
///      CertificateBody         Iso7816CertificateBody,
///      signature               DER Application specific
///  }
/// </code>
/// </remarks>
public partial class CVCertificate : Asn1Encodable {
	private CertificateBody certificateBody;

	private byte[] signature;

	private int valid;

	private static int bodyValid = 0x01;

	private static int signValid = 0x02;

	/// <summary>Sets the values of the certificate (body and signature).</summary>
	/// <param name="appSpe">is a ASN1TaggedObject object containing body and signature.</param>
	/// <remarks>Throws <c>IOException</c> if tags or value are incorrect.</remarks>
	private void SetPrivateData(Asn1TaggedObject appSpe) {
		valid = 0;
		if (appSpe.HasTag(IBerTags.Application, EacTags.CardholderCertificate)) {
			Asn1Sequence content = Asn1Sequence.GetInstance(appSpe.GetBaseUniversal(false, IBerTags.Sequence));
			Enumeration<object> en = content.Objects;
			while (en.HasMoreElements()) {
				object obj = en.NextElement();
				if (obj is Asn1TaggedObject) {
					Asn1TaggedObject aSpe = Asn1TaggedObject.GetInstance(obj, IBerTags.Application);
					switch (aSpe.TagNo) {
					case EacTags.CertificateContentTemplate:
						if (valid != 0) {
							throw new System.IO.IOException("certificate body repeated or out of order");
						}
						certificateBody = CertificateBody.GetInstance(aSpe);
						valid |= bodyValid;
						break;
					case EacTags.StaticInternalAuthentificationOneStep:
						if (valid != bodyValid) {
							throw new System.IO.IOException("signature repeated or out of order");
						}
						signature = Asn1OctetString.GetInstance(aSpe.GetBaseUniversal(false, IBerTags.OctetString)).GetOctets();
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

	/// <summary>Create an iso7816Certificate structure from an ASN1InputStream.</summary>
	/// <param name="aIS">the byte stream to parse.</param>
	/// <remarks>Throws <c>IOException</c> if there is a problem parsing the data.</remarks>
	public CVCertificate(Asn1InputStream aIS) {
		InitFrom(aIS);
	}

	/// <summary>Create an iso7816Certificate structure from a ASN1TaggedObject.</summary>
	/// <param name="appSpe">the ASN1TaggedObject object.</param>
	/// <remarks>Throws <c>IOException</c> if there is a problem parsing the data.</remarks>
	private CVCertificate(Asn1TaggedObject appSpe) {
		SetPrivateData(appSpe);
	}

	/// <summary>Create an iso7816Certificate structure from a body and its signature.</summary>
	/// <param name="body">the Iso7816CertificateBody object containing the body.</param>
	/// <param name="signature">the byte array containing the signature</param>
	/// <remarks>Throws <c>IOException</c> if there is a problem parsing the data.</remarks>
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

	/// <summary>Create an iso7816Certificate structure from an object.</summary>
	/// <param name="obj">the Object to extract the certificate from.</param>
	/// <returns>the Iso7816CertificateStructure represented by the byte stream.</returns>
	public static CVCertificate GetInstance(object obj) {
		if (obj is CVCertificate) {
			return (CVCertificate)obj;
		}
		else if (obj != null) {
			try {
				return new CVCertificate(Asn1TaggedObject.GetInstance(obj, IBerTags.Application));
			}
			catch (System.IO.IOException e) {
				throw new Asn1ParsingException("unable to parse data: " + e.Message, e);
			}
		}
		return null;
	}

	/// <summary>
	/// Gives the signature of the whole body. Type of signature is given in
	/// the Iso7816CertificateBody.Iso7816PublicKey.ASN1ObjectIdentifier
	/// </summary>
	/// <returns>the signature of the body.</returns>
	public virtual byte[] GetSignature() {
		return Arrays.Clone(signature);
	}

	/// <summary>Gives the body of the certificate.</summary>
	/// <value>the body.</value>
	public virtual CertificateBody Body {
		get {
			return certificateBody;
		}
	}

	/// <seealso cref="Asn1Encodable.ToAsn1Object"/>
	public override Asn1Object ToAsn1Object() {
		DerSequence seq = new DerSequence(certificateBody, EacTagged.Create(EacTags.StaticInternalAuthentificationOneStep, signature));
		return EacTagged.Create(EacTags.CardholderCertificate, seq);
	}

	/// <value>the Holder authorization and role (CVCA, DV, IS).</value>
	public virtual DerObjectIdentifier HolderAuthorization {
		get {
			CertificateHolderAuthorization cha = certificateBody.CertificateHolderAuthorization;
			return cha.Oid;
		}
	}

	/// <value>the date of the certificate generation</value>
	public virtual PackedDate EffectiveDate {
		get {
			return certificateBody.CertificateEffectiveDate;
		}
	}

	/// <value>
	/// the type of certificate (request or profile)
	///         value is either Iso7816CertificateBody.profileType
	///         or Iso7816CertificateBody.requestType. Any other value
	///         is not valid.
	/// </value>
	public virtual int CertificateType {
		get {
			return this.certificateBody.GetCertificateType();
		}
	}

	/// <value>the date of the certificate generation</value>
	public virtual PackedDate ExpirationDate {
		get {
			return certificateBody.CertificateExpirationDate;
		}
	}

	/// <summary>
	/// return a bits field coded on one byte. For signification of the
	/// several bit see Iso7816CertificateHolderAuthorization
	/// </summary>
	/// <value>role and access rigth</value>
	/// <seealso cref="CertificateHolderAuthorization"/>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual int Role {
		get {
			CertificateHolderAuthorization cha = certificateBody.CertificateHolderAuthorization;
			return cha.AccessRights;
		}
	}

	/// <value>the Authority Reference field of the certificate</value>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual CertificationAuthorityReference AuthorityReference {
		get {
			return certificateBody.CertificationAuthorityReference;
		}
	}

	/// <value>the Holder Reference Field of the certificate</value>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual CertificateHolderReference HolderReference {
		get {
			return certificateBody.CertificateHolderReference;
		}
	}

	/// <value>
	/// the bits corresponding to the role intented for the certificate
	///         See Iso7816CertificateHolderAuthorization static int for values
	/// </value>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual int HolderAuthorizationRole {
		get {
			int rights = certificateBody.CertificateHolderAuthorization.AccessRights;
			return rights & 0xC0;
		}
	}

	/// <value>
	/// the bits corresponding the authorizations contained in the certificate
	///         See Iso7816CertificateHolderAuthorization static int for values
	/// </value>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual Flags HolderAuthorizationRights {
		get {
			return new Flags(certificateBody.CertificateHolderAuthorization.AccessRights & 0x1F);
		}
	}
}
