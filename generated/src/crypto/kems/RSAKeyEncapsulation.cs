namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IKeyEncapsulation = Org.BouncyCastle.Crypto.IKeyEncapsulation;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>The RSA Key Encapsulation Mechanism (RSA-KEM) from ISO 18033-2.</summary>
/// <remarks>Deprecated. use RSAKEMGenerator, RSAKEMExtractor</remarks>
public partial class RsaKeyEncapsulation : IKeyEncapsulation {
	private IDerivationFunction kdf;

	private SecureRandom rnd;

	private RsaKeyParameters key;

	/// <summary>Set up the RSA-KEM.</summary>
	/// <param name="kdf">the key derivation function to be used.</param>
	/// <param name="rnd">the random source for the session key.</param>
	public RsaKeyEncapsulation(IDerivationFunction kdf, SecureRandom rnd) {
		this.kdf = kdf;
		this.rnd = rnd;
	}

	/// <summary>Initialise the RSA-KEM.</summary>
	/// <param name="key">the recipient's public (for encryption) or private (for decryption) key.</param>
	public virtual void Init(ICipherParameters key) {
		if (!(key is RsaKeyParameters)) {
			throw new System.ArgumentException("RSA key required");
		}
		this.key = (RsaKeyParameters)key;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("RSAKem", ConstraintUtils.BitsOfSecurityFor(this.key.Modulus), key, this.key.IsPrivate ? CryptoServicePurpose.Decryption : CryptoServicePurpose.Encryption));
	}

	/// <summary>Generate and encapsulate a random session key.</summary>
	/// <param name="out">the output buffer for the encapsulated key.</param>
	/// <param name="outOff">the offset for the output buffer.</param>
	/// <param name="keyLen">the length of the random session key.</param>
	/// <returns>the random session key.</returns>
	public virtual ICipherParameters Encrypt(byte[] @out, int outOff, int keyLen) {
		if (key.IsPrivate) {
			throw new System.ArgumentException("Public key required for encryption");
		}
		RsakemGenerator kemGen = new RsakemGenerator(keyLen, kdf, rnd);
		ISecretWithEncapsulation secEnc = kemGen.GenerateEncapsulated(key);
		byte[] encLen = secEnc.Encapsulation;
		JavaSystem.Arraycopy(encLen, 0, @out, outOff, encLen.Length);
		return new KeyParameter(secEnc.Secret);
	}

	/// <summary>Generate and encapsulate a random session key.</summary>
	/// <param name="out">the output buffer for the encapsulated key.</param>
	/// <param name="keyLen">the length of the random session key.</param>
	/// <returns>the random session key.</returns>
	public virtual ICipherParameters Encrypt(byte[] @out, int keyLen) {
		return Encrypt(@out, 0, keyLen);
	}

	/// <summary>Decrypt an encapsulated session key.</summary>
	/// <param name="in">the input buffer for the encapsulated key.</param>
	/// <param name="inOff">the offset for the input buffer.</param>
	/// <param name="inLen">the length of the encapsulated key.</param>
	/// <param name="keyLen">the length of the session key.</param>
	/// <returns>the session key.</returns>
	public virtual ICipherParameters Decrypt(byte[] @in, int inOff, int inLen, int keyLen) {
		if (!key.IsPrivate) {
			throw new System.ArgumentException("Private key required for decryption");
		}
		RsakemExtractor kemGen = new RsakemExtractor(key, keyLen, kdf);
		byte[] secEnc = kemGen.ExtractSecret(Arrays.CopyOfRange(@in, inOff, inOff + inLen));
		return new KeyParameter(secEnc);
	}

	/// <summary>Decrypt an encapsulated session key.</summary>
	/// <param name="in">the input buffer for the encapsulated key.</param>
	/// <param name="keyLen">the length of the session key.</param>
	/// <returns>the session key.</returns>
	public virtual ICipherParameters Decrypt(byte[] @in, int keyLen) {
		return Decrypt(@in, 0, @in.Length, keyLen);
	}
}
