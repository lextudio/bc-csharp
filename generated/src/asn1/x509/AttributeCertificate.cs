namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class AttributeCertificate : Asn1Encodable {
	internal AttributeCertificateInfo acinfo;

	internal AlgorithmIdentifier signatureAlgorithm;

	internal DerBitString signatureValue;

	/// <returns>an AttributeCertificate object</returns>
	public static AttributeCertificate GetInstance(object obj) {
		if (obj is AttributeCertificate) {
			return (AttributeCertificate)obj;
		}
		else if (obj != null) {
			return new AttributeCertificate(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public AttributeCertificate(AttributeCertificateInfo acinfo, AlgorithmIdentifier signatureAlgorithm, DerBitString signatureValue) {
		this.acinfo = acinfo;
		this.signatureAlgorithm = signatureAlgorithm;
		this.signatureValue = signatureValue;
	}

	private AttributeCertificate(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.acinfo = AttributeCertificateInfo.GetInstance(seq.GetObjectAt(0));
		this.signatureAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.signatureValue = DerBitString.GetInstance(seq.GetObjectAt(2));
		if (this.signatureValue.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
	}

	public virtual AttributeCertificateInfo ACInfo {
		get {
			return acinfo;
		}
	}

	public virtual AlgorithmIdentifier SignatureAlgorithm {
		get {
			return signatureAlgorithm;
		}
	}

	public virtual DerBitString SignatureValue {
		get {
			return signatureValue;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  AttributeCertificate ::= SEQUENCE {
	///       acinfo               AttributeCertificateInfo,
	///       signatureAlgorithm   AlgorithmIdentifier,
	///       signatureValue       BIT STRING
	///  }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(acinfo);
		v.Add(signatureAlgorithm);
		v.Add(signatureValue);
		return new DerSequence(v);
	}
}
