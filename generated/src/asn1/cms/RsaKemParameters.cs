namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>RFC 5990 RSA KEM parameters class.</summary>
/// <remarks>
/// <code>
///  RsaKemParameters ::= SEQUENCE {
///     keyDerivationFunction  KeyDerivationFunction,
///     keyLength              KeyLength
///   }
///
///   KeyDerivationFunction ::= AlgorithmIdentifier
///   KeyLength ::= INTEGER (1..MAX)
/// </code>
/// </remarks>
public partial class RsaKemParameters : Asn1Encodable {
	private readonly AlgorithmIdentifier keyDerivationFunction;

	private readonly BigInteger keyLength;

	private RsaKemParameters(Asn1Sequence sequence) {
		if (sequence.Count != 2) {
			throw new System.ArgumentException("ASN.1 SEQUENCE should be of length 2");
		}
		this.keyDerivationFunction = AlgorithmIdentifier.GetInstance(sequence.GetObjectAt(0));
		this.keyLength = DerInteger.GetInstance(sequence.GetObjectAt(1)).Value;
	}

	/// <summary>Base constructor.</summary>
	/// <param name="keyDerivationFunction">algorithm ID describing the key derivation function.</param>
	/// <param name="keyLength">length of key to be derived (in bytes).</param>
	public RsaKemParameters(AlgorithmIdentifier keyDerivationFunction, int keyLength) {
		this.keyDerivationFunction = keyDerivationFunction;
		this.keyLength = BigInteger.ValueOf(keyLength);
	}

	public static RsaKemParameters GetInstance(object o) {
		if (o is RsaKemParameters) {
			return (RsaKemParameters)o;
		}
		else if (o != null) {
			return new RsaKemParameters(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier KeyDerivationFunction {
		get {
			return keyDerivationFunction;
		}
	}

	public virtual BigInteger KeyLength {
		get {
			return keyLength;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(keyDerivationFunction, new DerInteger(keyLength));
	}
}
