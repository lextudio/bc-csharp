namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * RFC 9763 sec. 4 {@code RequesterCertificate} CSR attribute value carrying
 * the {@code id-aa-relatedCertRequest} request.
 * <pre>
 * RequesterCertificate ::= SEQUENCE {
 *     certID        IssuerAndSerialNumber,
 *     requestTime   BinaryTime,
 *     locationInfo  UniformResourceIdentifiers,
 *     signature     BIT STRING }
 *
 * UniformResourceIdentifiers ::= SEQUENCE SIZE (1..MAX) OF URI
 * URI ::= IA5String
 * </pre>
 * The {@code signature} field carries a digital signature, computed with the
 * private key associated with the certificate identified by {@code certID},
 * over the concatenation of the DER-encoded {@code certID} and the DER-encoded
 * {@code requestTime} (RFC 9763 sec. 4.1, "<em>concatenation of DER-encoded
 * IssuerAndSerialNumber and BinaryTime</em>" — NOT a SEQUENCE wrapper). The
 * locations in {@code locationInfo} are HTTP(S) URIs or {@code data:} URIs
 * (RFC 2397) from which the CA can retrieve the related certificate.
 * <p>
 * No AlgorithmIdentifier field accompanies the signature; the verifier must
 * derive the signature algorithm from the related certificate itself (its
 * SubjectPublicKeyInfo plus any policy the CA applies).
 * <p>
 * Identified by
 * {@link PKCSObjectIdentifiers#id_aa_relatedCertRequest}
 * (OID 1.2.840.113549.1.9.16.2.60); it is the value of that PKCS#9 attribute
 * in a {@code CertificationRequestInfo}.
 */
public partial class RequesterCertificate : Asn1Encodable {
	private readonly IssuerAndSerialNumber certID;

	private readonly BinaryTime requestTime;

	private readonly Asn1Sequence locationInfo;

	private readonly DerBitString signature;

	public static RequesterCertificate GetInstance(object obj) {
		if (obj is RequesterCertificate) {
			return (RequesterCertificate)obj;
		}
		if (obj != null) {
			return new RequesterCertificate(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public RequesterCertificate(IssuerAndSerialNumber certID, BinaryTime requestTime, string[] locationInfo, byte[] signature) {
		if (certID == null) {
			throw new System.ArgumentNullException(null, "'certID' cannot be null");
		}
		if (requestTime == null) {
			throw new System.ArgumentNullException(null, "'requestTime' cannot be null");
		}
		if (locationInfo == null || locationInfo.Length == 0) {
			throw new System.ArgumentException("'locationInfo' must contain at least one URI");
		}
		if (signature == null) {
			throw new System.ArgumentNullException(null, "'signature' cannot be null");
		}
		Asn1EncodableVector uriVec = new Asn1EncodableVector(locationInfo.Length);
		for (int i = 0; i < locationInfo.Length; i++) {
			if (locationInfo[i] == null) {
				throw new System.ArgumentNullException(null, "'locationInfo' entries cannot be null");
			}
			uriVec.Add(new DerIA5String(locationInfo[i]));
		}
		this.certID = certID;
		this.requestTime = requestTime;
		this.locationInfo = new DerSequence(uriVec);
		this.signature = new DerBitString(signature);
	}

	private RequesterCertificate(Asn1Sequence seq) {
		if (seq.Count != 4) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.certID = IssuerAndSerialNumber.GetInstance(seq.GetObjectAt(0));
		this.requestTime = BinaryTime.GetInstance(seq.GetObjectAt(1));
		this.locationInfo = Asn1Sequence.GetInstance(seq.GetObjectAt(2));
		this.signature = DerBitString.GetInstance(seq.GetObjectAt(3));
		if (this.signature.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
		if (locationInfo.Count < 1) {
			throw new System.ArgumentException("locationInfo SEQUENCE must contain at least one URI");
		}
	}

	public virtual IssuerAndSerialNumber GetCertID() {
		return certID;
	}

	public virtual BinaryTime GetRequestTime() {
		return requestTime;
	}

	/*
	 * @return the URIs from which the related certificate can be retrieved,
	 *         in the encoded order. Per RFC 9763 sec. 4 these are typically
	 *         HTTP/HTTPS URLs or {@code data:} URIs (RFC 2397).
	 */
	public virtual string[] GetLocationInfo() {
		string[] uris = new string[locationInfo.Count];
		for (int i = 0; i < uris.Length; i++) {
			uris[i] = Asn1ia5String.GetInstance(locationInfo.GetObjectAt(i)).GetString();
		}
		return uris;
	}

	public virtual DerBitString GetSignature() {
		return signature;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(certID);
		v.Add(requestTime);
		v.Add(locationInfo);
		v.Add(signature);
		return new DerSequence(v);
	}
}
