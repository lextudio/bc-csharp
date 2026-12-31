namespace Org.BouncyCastle.Asn1.Mozilla;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;

/// <summary>
/// <code>
///  SignedPublicKeyAndChallenge ::= SEQUENCE {
///    publicKeyAndChallenge PublicKeyAndChallenge,
///    signatureAlgorithm AlgorithmIdentifier,
///    signature BIT STRING
///  }
/// </code>
/// </summary>
public partial class SignedPublicKeyAndChallenge : Asn1Encodable {
	private readonly global::Org.BouncyCastle.Asn1.Mozilla.PublicKeyAndChallenge pubKeyAndChal;

	private readonly Asn1Sequence pkacSeq;

	public static SignedPublicKeyAndChallenge GetInstance(object obj) {
		if (obj is SignedPublicKeyAndChallenge) {
			return (SignedPublicKeyAndChallenge)obj;
		}
		else if (obj != null) {
			return new SignedPublicKeyAndChallenge(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private SignedPublicKeyAndChallenge(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		pkacSeq = seq;
		pubKeyAndChal = global::Org.BouncyCastle.Asn1.Mozilla.PublicKeyAndChallenge.GetInstance(seq.GetObjectAt(0));
		if (DerBitString.GetInstance(seq.GetObjectAt(2)).PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
	}

	public override Asn1Object ToAsn1Object() {
		return pkacSeq;
	}

	public virtual global::Org.BouncyCastle.Asn1.Mozilla.PublicKeyAndChallenge PublicKeyAndChallenge {
		get {
			return pubKeyAndChal;
		}
	}

	public virtual AlgorithmIdentifier SignatureAlgorithm {
		get {
			return AlgorithmIdentifier.GetInstance(pkacSeq.GetObjectAt(1));
		}
	}

	public virtual DerBitString Signature {
		get {
			return DerBitString.GetInstance(pkacSeq.GetObjectAt(2));
		}
	}
}
