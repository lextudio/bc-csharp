namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>PKCS10 Certification request object.</summary>
/// <remarks>
/// <code>
/// CertificationRequest ::= SEQUENCE {
///   certificationRequestInfo  CertificationRequestInfo,
///   signatureAlgorithm        AlgorithmIdentifier{{ SignatureAlgorithms }},
///   signature                 BIT STRING
/// }
/// </code>
/// </remarks>
public partial class CertificationRequest : Asn1Encodable {
	protected CertificationRequestInfo reqInfo = null;

	protected AlgorithmIdentifier sigAlgId = null;

	protected DerBitString sigBits = null;

	public static CertificationRequest GetInstance(object o) {
		if (o is CertificationRequest) {
			return (CertificationRequest)o;
		}
		if (o != null) {
			return new CertificationRequest(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	protected CertificationRequest() {
	}

	public CertificationRequest(CertificationRequestInfo requestInfo, AlgorithmIdentifier algorithm, DerBitString signature) {
		this.reqInfo = requestInfo;
		this.sigAlgId = algorithm;
		this.sigBits = signature;
	}

	/// <remarks>Deprecated. use getInstance()</remarks>
	public CertificationRequest(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		reqInfo = CertificationRequestInfo.GetInstance(seq.GetObjectAt(0));
		sigAlgId = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		sigBits = DerBitString.GetInstance(seq.GetObjectAt(2));
		if (sigBits.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
	}

	public virtual CertificationRequestInfo CertificationRequestInfo {
		get {
			return reqInfo;
		}
	}

	public virtual AlgorithmIdentifier SignatureAlgorithm {
		get {
			return sigAlgId;
		}
	}

	public virtual DerBitString Signature {
		get {
			return sigBits;
		}
	}

	public override Asn1Object ToAsn1Object() {
		// Construct the CertificateRequest
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(reqInfo);
		v.Add(sigAlgId);
		v.Add(sigBits);
		return new DerSequence(v);
	}
}
