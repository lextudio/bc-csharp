namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class RsaBlindingParameters : ICipherParameters {
	private RsaKeyParameters publicKey;

	private BigInteger blindingFactor;

	public RsaBlindingParameters(RsaKeyParameters publicKey, BigInteger blindingFactor) {
		if (publicKey is RsaPrivateCrtKeyParameters) {
			throw new System.ArgumentException("RSA parameters should be for a public key");
		}
		this.publicKey = publicKey;
		this.blindingFactor = blindingFactor;
	}

	public virtual RsaKeyParameters PublicKey {
		get {
			return publicKey;
		}
	}

	public virtual BigInteger BlindingFactor {
		get {
			return blindingFactor;
		}
	}
}
