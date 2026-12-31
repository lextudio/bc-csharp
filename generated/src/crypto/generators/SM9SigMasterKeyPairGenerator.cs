namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9SigMasterPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9SigMasterPrivateKeyParameters;

/// <summary>
/// Generates an SM9 signature master key pair (ks, P_pub-s = [ks]P2), where the
/// master private key ks is chosen uniformly from [1, N-1] (GM/T 0044.2-2016, 5.3).
/// </summary>
public partial class Sm9SigMasterKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	/// <summary>
	/// Draws of ks allowed for one key pair. A draw is discarded when it falls outside [1, N-1],
	/// which a draw of N's bit length does with probability under 0.29, so needing this many in a
	/// row has a probability below 2^-220: reaching it means the random source is not producing
	/// usable values rather than that the draws were unlucky.
	/// </summary>
	private const int MAX_REDRAWS = 128;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		SecureRandom rand = CryptoServicesRegistrar.GetSecureRandom(random);
		// ks in [1, N-1], drawn and range-checked here rather than by
		// BigIntegers.createRandomInRange, which after a thousand draws out of range falls back to
		// one that cannot fail - for a source that yields only zeros, ks = 1
		BigInteger n = Sm9Curve.N;
		BigInteger ks;
		int attempt = 0;
		do {
			if (attempt++ == MAX_REDRAWS) {
				throw new System.InvalidOperationException("SM9 master key generation could not draw a usable key");
			}
			ks = BigIntegers.CreateRandomBigInteger(n.BitLength(), rand);
		} while (ks.Signum() == 0 || ks.CompareTo(n) >= 0);
		Sm9SigMasterPrivateKeyParameters priv = new Sm9SigMasterPrivateKeyParameters(ks);
		return new AsymmetricCipherKeyPair(priv.GetPublicKeyParameters(), priv);
	}
}
