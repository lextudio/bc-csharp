namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/// <summary>
/// <code>
/// SignatureCheck ::= SEQUENCE {
///        signatureAlgorithm   AlgorithmIdentifier,
///        certificates         [0] EXPLICIT Certificates OPTIONAL,
///        signatureValue       BIT STRING
/// }
///
/// Certificates ::= SEQUENCE OF Certificate
/// </code>
/// </summary>
public partial class SignatureCheck : Asn1Encodable {
	private readonly AlgorithmIdentifier signatureAlgorithm;

	private readonly Asn1Sequence certificates;

	private readonly DerBitString signatureValue;

	public SignatureCheck(AlgorithmIdentifier signatureAlgorithm, byte[] signature) {
		this.signatureAlgorithm = signatureAlgorithm;
		this.certificates = null;
		this.signatureValue = new DerBitString(Arrays.Clone(signature));
	}

	public SignatureCheck(AlgorithmIdentifier signatureAlgorithm, X509CertificateStructure[] certificates, byte[] signature) {
		this.signatureAlgorithm = signatureAlgorithm;
		this.certificates = new DerSequence(certificates);
		this.signatureValue = new DerBitString(Arrays.Clone(signature));
	}

	private SignatureCheck(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		if (count < 2 || count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.signatureAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(pos++));
		Asn1Sequence certificates = null;
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				certificates = Asn1Sequence.GetTagged(tag0, true);
			}
		}
		this.certificates = certificates;
		this.signatureValue = DerBitString.GetInstance(seq.GetObjectAt(pos++));
		if (this.signatureValue.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
		if (pos != count) {
			throw new System.ArgumentException("Unexpected elements in sequence");
		}
	}

	public static SignatureCheck GetInstance(object o) {
		if (o is SignatureCheck) {
			return (SignatureCheck)o;
		}
		else if (o != null) {
			return new SignatureCheck(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerBitString Signature {
		get {
			return new DerBitString(signatureValue.Bytes, signatureValue.PadBits);
		}
	}

	public virtual AlgorithmIdentifier GetSignatureAlgorithm() {
		return signatureAlgorithm;
	}

	public virtual X509CertificateStructure[] Certificates {
		get {
			if (certificates == null) {
				return null;
			}
			X509CertificateStructure[] certs = new X509CertificateStructure[certificates.Count];
			for (int i = 0; i != certs.Length; i++) {
				certs[i] = X509CertificateStructure.GetInstance(certificates.GetObjectAt(i));
			}
			return certs;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(signatureAlgorithm);
		if (certificates != null) {
			v.Add(new DerTaggedObject(0, certificates));
		}
		v.Add(signatureValue);
		return new DerSequence(v);
	}
}
