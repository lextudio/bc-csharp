namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>From https://datatracker.ietf.org/doc/html/rfc8018</summary>
/// <remarks>
/// <code>
/// PBMAC1-params ::= SEQUENCE {
///     keyDerivationFunc AlgorithmIdentifier {{PBMAC1-KDFs}},
///     messageAuthScheme AlgorithmIdentifier {{PBMAC1-MACs}} }
/// </code>
/// </remarks>
public partial class Pbmac1Params : Asn1Encodable, IPkcsObjectIdentifiers {
	private AlgorithmIdentifier func;

	private AlgorithmIdentifier scheme;

	public static Pbmac1Params GetInstance(object obj) {
		if (obj is Pbmac1Params) {
			return (Pbmac1Params)obj;
		}
		if (obj != null) {
			return new Pbmac1Params(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public Pbmac1Params(AlgorithmIdentifier keyDevFunc, AlgorithmIdentifier encScheme) {
		this.func = keyDevFunc;
		this.scheme = encScheme;
	}

	private Pbmac1Params(Asn1Sequence obj) {
		if (obj.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + obj.Count);
		}
		Asn1Sequence funcSeq = Asn1Sequence.GetInstance(obj.GetObjectAt(0).ToAsn1Object());
		if (funcSeq.GetObjectAt(0).Equals(IPkcsObjectIdentifiers.IdPbkdf2)) {
			func = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdPbkdf2, Pbkdf2Params.GetInstance(funcSeq.GetObjectAt(1)));
		}
		else {
			func = AlgorithmIdentifier.GetInstance(funcSeq);
		}
		scheme = AlgorithmIdentifier.GetInstance(obj.GetObjectAt(1));
	}

	public virtual AlgorithmIdentifier KeyDerivationFunc {
		get {
			return func;
		}
	}

	public virtual AlgorithmIdentifier MessageAuthScheme {
		get {
			return scheme;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(func, scheme);
	}
}
