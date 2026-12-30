namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1ParsingException = Org.BouncyCastle.Asn1.Asn1ParsingException;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class CVCertificateRequest : Asn1Encodable {
	private readonly Asn1TaggedObject original;

	private CertificateBody certificateBody;

	private byte[] innerSignature = null;

	private byte[] outerSignature = null;

	private const int bodyValid = 0x01;

	private const int signValid = 0x02;

	private CVCertificateRequest(Asn1TaggedObject request) {
		this.original = request;
		if (request.HasTag(IBerTags.APPLICATION, EacTags.AUTHENTIFICATION_DATA)) {
			Asn1Sequence seq = Asn1Sequence.GetInstance(request.GetBaseUniversal(false, IBerTags.SEQUENCE));
			// the inner request, an optional certification authority reference, then the outer signature
			if (seq.Count < 2 || seq.Count > 3) {
				throw new System.IO.IOException("Bad sequence size: " + seq.Count);
			}
			InitCertBody(Asn1TaggedObject.GetInstance(seq.GetObjectAt(0), IBerTags.APPLICATION));
			if (seq.Count == 3) {
				Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.APPLICATION, EacTags.ISSUER_IDENTIFICATION_NUMBER);
			}
			outerSignature = Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(seq.Count - 1), IBerTags.APPLICATION, EacTags.STATIC_INTERNAL_AUTHENTIFICATION_ONE_STEP).GetBaseUniversal(false, IBerTags.OCTET_STRING)).GetOctets();
		}
		else {
			InitCertBody(request);
		}
	}

	private void InitCertBody(Asn1TaggedObject request) {
		if (request.HasTag(IBerTags.APPLICATION, EacTags.CARDHOLDER_CERTIFICATE)) {
			int valid = 0;
			Asn1Sequence seq = Asn1Sequence.GetInstance(request.GetBaseUniversal(false, IBerTags.SEQUENCE));
			for (Enumeration<object> en = seq.GetObjects(); en.HasMoreElements(); ) {
				Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(en.NextElement(), IBerTags.APPLICATION);
				switch (tObj.TagNo) {
				case EacTags.CERTIFICATE_CONTENT_TEMPLATE:
					if (valid != 0) {
						throw new System.IO.IOException("certificate body repeated or out of order");
					}
					certificateBody = CertificateBody.GetInstance(tObj);
					valid |= bodyValid;
					break;
				case EacTags.STATIC_INTERNAL_AUTHENTIFICATION_ONE_STEP:
					if ((valid & signValid) != 0) {
						throw new System.IO.IOException("signature repeated");
					}
					innerSignature = Asn1OctetString.GetInstance(tObj.GetBaseUniversal(false, IBerTags.OCTET_STRING)).GetOctets();
					valid |= signValid;
					break;
				default:
					throw new System.IO.IOException("Invalid tag, not an CV Certificate Request element:" + tObj.TagNo);
				}
			}
			if ((valid & (bodyValid | signValid)) == 0) {
				throw new System.IO.IOException("Invalid CARDHOLDER_CERTIFICATE in request:" + request.TagNo);
			}
		}
		else {
			throw new System.IO.IOException("not a CARDHOLDER_CERTIFICATE in request:" + request.TagNo);
		}
	}

	public static CVCertificateRequest GetInstance(object obj) {
		if (obj is CVCertificateRequest) {
			return (CVCertificateRequest)obj;
		}
		else if (obj != null) {
			try {
				return new CVCertificateRequest(Asn1TaggedObject.GetInstance(obj, IBerTags.APPLICATION));
			}
			catch (System.IO.IOException e) {
				throw new Asn1ParsingException("unable to parse data: " + e.Message, e);
			}
		}
		return null;
	}

	/*
	 * Returns the body of the certificate template
	 *
	 * @return the body.
	 */
	public virtual CertificateBody GetCertificateBody() {
		return certificateBody;
	}

	/*
	 * Return the public key data object carried in the request
	 * @return  the public key
	 */
	public virtual PublicKeyDataObject GetPublicKey() {
		return certificateBody.GetPublicKey();
	}

	public virtual byte[] GetInnerSignature() {
		return Arrays.Clone(innerSignature);
	}

	public virtual byte[] GetOuterSignature() {
		return Arrays.Clone(outerSignature);
	}

	public virtual bool HasOuterSignature() {
		return outerSignature != null;
	}

	public override Asn1Object ToAsn1Object() {
		if (original != null) {
			return original;
		}
		else {
			DerSequence seq = new DerSequence(certificateBody, EacTagged.Create(EacTags.STATIC_INTERNAL_AUTHENTIFICATION_ONE_STEP, innerSignature));
			return EacTagged.Create(EacTags.CARDHOLDER_CERTIFICATE, seq);
		}
	}
}
