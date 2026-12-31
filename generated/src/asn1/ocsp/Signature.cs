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

public partial class Signature : Asn1Encodable {
	internal AlgorithmIdentifier signatureAlgorithm;

	internal DerBitString signature;

	internal Asn1Sequence certs;

	public Signature(AlgorithmIdentifier signatureAlgorithm, DerBitString signature) {
		this.signatureAlgorithm = signatureAlgorithm;
		this.signature = signature;
	}

	public Signature(AlgorithmIdentifier signatureAlgorithm, DerBitString signature, Asn1Sequence certs) {
		this.signatureAlgorithm = signatureAlgorithm;
		this.signature = signature;
		this.certs = certs;
	}

	private Signature(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		signatureAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		signature = DerBitString.Convert(DerBitString.GetInstance(seq.GetObjectAt(1)));
		if (signature.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
		if (seq.Count == 3) {
			certs = Asn1Sequence.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(2), IBerTags.ContextSpecific, 0), true);
		}
	}

	public static Signature GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static Signature GetInstance(object obj) {
		if (obj is Signature) {
			return (Signature)obj;
		}
		else if (obj != null) {
			return new Signature(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual AlgorithmIdentifier SignatureAlgorithm {
		get {
			return signatureAlgorithm;
		}
	}

	public virtual DerBitString GetSignature() {
		return signature;
	}

	public virtual Asn1Sequence Certs {
		get {
			return certs;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// Signature       ::=     SEQUENCE {
	///     signatureAlgorithm      AlgorithmIdentifier,
	///     signature               BIT STRING,
	///     certs               [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL}
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(signatureAlgorithm);
		v.Add(signature);
		if (certs != null) {
			v.Add(new DerTaggedObject(true, 0, certs));
		}
		return new DerSequence(v);
	}
}
