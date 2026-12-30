namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class RsaKeyGenerationParameters : KeyGenerationParameters {
	private BigInteger publicExponent;

	private int certainty;

	public RsaKeyGenerationParameters(BigInteger publicExponent, SecureRandom random, int strength, int certainty) : base(random, strength) {
		if (strength < 12) {
			throw new System.ArgumentException("key strength too small");
		}
		//
		// public exponent cannot be even
		//
		if (!publicExponent.TestBit(0)) {
			throw new System.ArgumentException("public exponent cannot be even");
		}
		this.publicExponent = publicExponent;
		this.certainty = certainty;
	}

	public virtual BigInteger PublicExponent {
		get {
			return publicExponent;
		}
	}

	public virtual int Certainty {
		get {
			return certainty;
		}
	}
}
