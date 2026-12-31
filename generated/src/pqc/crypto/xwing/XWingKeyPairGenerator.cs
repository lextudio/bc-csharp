namespace Org.BouncyCastle.Pqc.Crypto.Xwing;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using FixedSecureRandom = Org.BouncyCastle.Crypto.Prng.FixedSecureRandom;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using MLKemKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.MLKemKeyGenerationParameters;
using MLKemKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.MLKemKeyPairGenerator;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using X25519KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.X25519KeyGenerationParameters;
using X25519KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.X25519KeyPairGenerator;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;

/// <summary>Generates key pairs compatible with the X-Wing hybrid Key Encapsulation Mechanism (KEM).</summary>
/// <seealso href="https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/07/"/>
/// <remarks>
/// This class produces key pairs that include both X25519 and ML-KEM-768 components,
/// suitable for use in the X-Wing KEM as specified in the IETF draft.
/// </remarks>
public partial class XWingKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SecureRandom random;

	private void Initialize(KeyGenerationParameters param) {
		this.random = param.Random;
	}

	internal static AsymmetricCipherKeyPair GenKeyPair(byte[] seed) {
		// Step 2: Expand seed to 96 bytes using SHAKE256
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(seed, 0, seed.Length);
		byte[] expanded = new byte[96];
		shake.Output(expanded, 0, expanded.Length);
		// Step 3: Split expanded bytes
		byte[] mlkemSeed = Arrays.CopyOfRange(expanded, 0, 64);
		byte[] skX = Arrays.CopyOfRange(expanded, 64, 96);
		// Step 4a: Generate ML-KEM key pair deterministically
		SecureRandom mlkemRandom = new FixedSecureRandom(mlkemSeed);
		MLKemKeyPairGenerator mlkemKeyGen = new MLKemKeyPairGenerator();
		mlkemKeyGen.Init(new MLKemKeyGenerationParameters(mlkemRandom, MLKemParameters.ml_kem_768));
		AsymmetricCipherKeyPair mlkemKp = mlkemKeyGen.GenerateKeyPair();
		MLKemPublicKeyParameters mlkemPub = (MLKemPublicKeyParameters)mlkemKp.Public;
		MLKemPrivateKeyParameters mlkemPriv = (MLKemPrivateKeyParameters)mlkemKp.Private;
		// Step 4b: Generate X25519 key pair deterministically
		SecureRandom xdhRandom = new FixedSecureRandom(skX);
		X25519KeyPairGenerator xdhKeyGen = new X25519KeyPairGenerator();
		xdhKeyGen.Init(new X25519KeyGenerationParameters(xdhRandom));
		AsymmetricCipherKeyPair xdhKp = xdhKeyGen.GenerateKeyPair();
		X25519PublicKeyParameters xdhPub = (X25519PublicKeyParameters)xdhKp.Public;
		X25519PrivateKeyParameters xdhPriv = (X25519PrivateKeyParameters)xdhKp.Private;
		// Step 5: Create X-Wing keys
		return new AsymmetricCipherKeyPair(new XWingPublicKeyParameters(mlkemPub, xdhPub), new XWingPrivateKeyParameters(seed, mlkemPriv, xdhPriv, mlkemPub, xdhPub));
	}

	public virtual void Init(KeyGenerationParameters param) {
		this.Initialize(param);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		// Step 1: Generate 32-byte random seed
		byte[] seed = new byte[32];
		random.NextBytes(seed);
		return GenKeyPair(seed);
	}
}
