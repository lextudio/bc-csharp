namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using Bls12_381BasicScheme = Org.BouncyCastle.Crypto.Bls.Bls12_381BasicScheme;
using BlsKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.BlsKeyGenerationParameters;
using BlsParameters = Org.BouncyCastle.Crypto.Parameters.BlsParameters;
using BlsPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.BlsPrivateKeyParameters;
using BlsPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.BlsPublicKeyParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Generates a BLS signature scheme keypair. The secret key is derived from
/// <c>SecureRandom</c> input keying material via the
/// draft-irtf-cfrg-bls-signature sec. 2.3 <c>KeyGen</c> procedure
/// (HKDF-SHA256 with the spec's salt rotation), so a given random source
/// produces a uniform secret in <c>[1, r - 1]</c>.
/// </summary>
public partial class BlsKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private BlsParameters parameters;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		if (!(param is BlsKeyGenerationParameters)) {
			throw new System.ArgumentException("param must be a BLSKeyGenerationParameters");
		}
		this.parameters = ((BlsKeyGenerationParameters)param).Parameters;
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		if (parameters == null) {
			throw new System.InvalidOperationException("generator not initialised");
		}
		if (parameters != BlsParameters.bls12_381) {
			throw new System.InvalidOperationException("unsupported BLS family: " + parameters.Name);
		}
		// Draw 32 bytes of IKM from the SecureRandom (the spec's minimum).
		// Feeding this through KeyGen / HKDF gives a uniform secret in
		// [1, r - 1].
		//
		// The try/finally wipe of ikm is load-bearing: KeyGen is a pure
		// deterministic function of (IKM, salt, key_info), and salt /
		// key_info are fixed public constants for this generator. So
		// anyone who reads ikm from a heap dump can derive the same sk by
		// re-running keyGen offline — i.e. ikm is effectively a second
		// copy of the secret-key bytes. Without the wipe, the bytes
		// survive until the next GC collects the local stack frame and
		// the array body; with the wipe the residence window is the body
		// of the try-block. (The constant-time scalar-mult work at
		// sign-time would be pointless if a heap inspector could just
		// read the seed material from a separate file.)
		byte[] ikm = new byte[32];
		byte[] sk = null;
		try {
			random.NextBytes(ikm);
			sk = Bls12_381BasicScheme.KeyGenEncoded(ikm, new byte[0]);
			ECPoint pk = Bls12_381BasicScheme.SkToPk(sk);
			return new AsymmetricCipherKeyPair(new BlsPublicKeyParameters(parameters, pk), new BlsPrivateKeyParameters(parameters, sk));
		}
		finally {
			Arrays.Fill(ikm, unchecked((byte)(0)));
			if (sk != null) {
				Arrays.Fill(sk, unchecked((byte)(0)));
			}
		}
	}
}
