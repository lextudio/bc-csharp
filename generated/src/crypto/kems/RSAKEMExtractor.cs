namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using RsaBlindedEngine = Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * The RSA Key Encapsulation Mechanism (RSA-KEM) from ISO 18033-2.
 * <p>
 * Decapsulation raises the caller-supplied encapsulation to the private exponent through
 * {@link RSABlindedEngine}, so the operation is blinded where the key permits it - a
 * decapsulation oracle is attacker-driven, and an unblinded exponentiation exposes the
 * private exponent to a remote timing attack. Blinding requires CRT key material carrying
 * a public exponent (an {@link org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters});
 * for a key holding only the private exponent the exponentiation is unblinded, as elsewhere
 * in the provider.
 */
public partial class RsakemExtractor : IEncapsulatedSecretExtractor {
	private readonly RsaKeyParameters privKey;

	private readonly int keyLen;

	private readonly SecureRandom random;

	private IDerivationFunction kdf;

	/*
	 * Equivalent to {@link #RSAKEMExtractor(RSAKeyParameters, int, DerivationFunction, SecureRandom)}
	 * with a {@link SecureRandom} obtained from {@link CryptoServicesRegistrar}.
	 *
	 * @param privKey the decryption key.
	 * @param keyLen length in bytes of key to generate.
	 * @param kdf the key derivation function to be used.
	 */
	public RsakemExtractor(RsaKeyParameters privKey, int keyLen, IDerivationFunction kdf) : this(privKey, keyLen, kdf, CryptoServicesRegistrar.GetSecureRandom()) {
	}

	/*
	 * Set up the RSA-KEM.
	 *
	 * @param privKey the decryption key.
	 * @param keyLen length in bytes of key to generate.
	 * @param kdf the key derivation function to be used.
	 * @param random source of randomness for the decapsulation blinding factor; must not be
	 *               {@code null} - use {@link #RSAKEMExtractor(RSAKeyParameters, int, DerivationFunction)}
	 *               for the {@link CryptoServicesRegistrar} default.
	 */
	public RsakemExtractor(RsaKeyParameters privKey, int keyLen, IDerivationFunction kdf, SecureRandom random) {
		if (privKey == null) {
			throw new System.ArgumentNullException(null, "'privKey' cannot be null");
		}
		if (!privKey.IsPrivate) {
			throw new System.ArgumentException("private key required for encryption");
		}
		if (random == null) {
			throw new System.ArgumentNullException(null, "'random' cannot be null");
		}
		this.privKey = privKey;
		this.keyLen = keyLen;
		this.kdf = kdf;
		this.random = random;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("RSAKem", ConstraintUtils.BitsOfSecurityFor(this.privKey.Modulus), privKey, CryptoServicePurpose.DECRYPTION));
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		BigInteger n = privKey.Modulus;
		RsaBlindedEngine engine = new RsaBlindedEngine();
		engine.Init(false, new ParametersWithRandom(privKey, random));
		// Decrypt the ephemeral random and encode it
		byte[] rEnc = engine.ProcessBlock(encapsulation, 0, encapsulation.Length);
		BigInteger r = new BigInteger(1, rEnc);
		Arrays.Fill(rEnc, unchecked((byte)(0)));
		return RsakemGenerator.GenerateKey(kdf, n, r, keyLen);
	}

	public virtual int EncapsulationLength {
		get {
			return (privKey.Modulus.BitLength() + 7) / 8;
		}
	}
}
