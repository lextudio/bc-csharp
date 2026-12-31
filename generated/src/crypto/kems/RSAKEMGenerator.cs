namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using KdfParameters = Org.BouncyCastle.Crypto.Parameters.KdfParameters;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>The RSA Key Encapsulation Mechanism (RSA-KEM) from ISO 18033-2.</summary>
public partial class RsakemGenerator : IEncapsulatedSecretGenerator {
	private static readonly BigInteger ZERO = BigInteger.ValueOf(0);

	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private readonly int keyLen;

	private IDerivationFunction kdf;

	private SecureRandom rnd;

	/// <summary>Set up the RSA-KEM.</summary>
	/// <param name="kdf">the key derivation function to be used.</param>
	/// <param name="rnd">the random source for the session key.</param>
	public RsakemGenerator(int keyLen, IDerivationFunction kdf, SecureRandom rnd) {
		this.keyLen = keyLen;
		this.kdf = kdf;
		this.rnd = rnd;
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		RsaKeyParameters key = (RsaKeyParameters)recipientKey;
		if (key.IsPrivate) {
			throw new System.ArgumentException("public key required for encryption");
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("RSAKem", ConstraintUtils.BitsOfSecurityFor(key.Modulus), key, CryptoServicePurpose.Encryption));
		BigInteger n = key.Modulus;
		BigInteger e = key.Exponent;
		// Generate the ephemeral random and encode it
		BigInteger r = BigIntegers.CreateRandomInRange(ZERO, n.Subtract(ONE), rnd);
		// Encrypt the random and encode it
		BigInteger c = r.ModPow(e, n);
		byte[] C = BigIntegers.AsUnsignedByteArray((n.BitLength() + 7) / 8, c);
		return new SecretWithEncapsulationImpl(GenerateKey(kdf, n, r, keyLen), C);
	}

	internal static byte[] GenerateKey(IDerivationFunction kdf, BigInteger n, BigInteger r, int keyLen) {
		byte[] R = BigIntegers.AsUnsignedByteArray((n.BitLength() + 7) / 8, r);
		// Initialise the KDF
		kdf.Init(new KdfParameters(R, null));
		// Generate the secret key
		byte[] K = new byte[keyLen];
		kdf.GenerateBytes(K, 0, K.Length);
		return K;
	}
}
