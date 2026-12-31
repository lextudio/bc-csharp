namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>OCSP RFC 2560, RFC 6960</summary>
/// <remarks>
/// <code>
/// BasicOCSPResponse       ::= SEQUENCE {
///    tbsResponseData      ResponseData,
///    signatureAlgorithm   AlgorithmIdentifier,
///    signature            BIT STRING,
///    certs                [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
/// </code>
/// </remarks>
public partial class BasicOcspResponse : Asn1Encodable {
	private ResponseData tbsResponseData;

	private AlgorithmIdentifier signatureAlgorithm;

	private DerBitString signature;

	private Asn1Sequence certs;

	public BasicOcspResponse(ResponseData tbsResponseData, AlgorithmIdentifier signatureAlgorithm, DerBitString signature, Asn1Sequence certs) {
		this.tbsResponseData = tbsResponseData;
		this.signatureAlgorithm = signatureAlgorithm;
		this.signature = signature;
		this.certs = certs;
	}

	private BasicOcspResponse(Asn1Sequence seq) {
		if (seq.Count < 3 || seq.Count > 4) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.tbsResponseData = ResponseData.GetInstance(seq.GetObjectAt(0));
		this.signatureAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.signature = DerBitString.Convert(DerBitString.GetInstance(seq.GetObjectAt(2)));
		if (this.signature.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
		if (seq.Count > 3) {
			this.certs = Asn1Sequence.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(3), IBerTags.ContextSpecific, 0), true);
		}
	}

	public static BasicOcspResponse GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static BasicOcspResponse GetInstance(object obj) {
		if (obj is BasicOcspResponse) {
			return (BasicOcspResponse)obj;
		}
		else if (obj != null) {
			return new BasicOcspResponse(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual ResponseData TbsResponseData {
		get {
			return tbsResponseData;
		}
	}

	public virtual AlgorithmIdentifier SignatureAlgorithm {
		get {
			return signatureAlgorithm;
		}
	}

	public virtual DerBitString Signature {
		get {
			return signature;
		}
	}

	public virtual Asn1Sequence Certs {
		get {
			return certs;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// BasicOCSPResponse       ::= SEQUENCE {
	///      tbsResponseData      ResponseData,
	///      signatureAlgorithm   AlgorithmIdentifier,
	///      signature            BIT STRING,
	///      certs                [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(tbsResponseData);
		v.Add(signatureAlgorithm);
		v.Add(signature);
		if (certs != null) {
			v.Add(new DerTaggedObject(true, 0, certs));
		}
		return new DerSequence(v);
	}
}
