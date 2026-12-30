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

/*
 * The RSA Key Encapsulation Mechanism (RSA-KEM) from ISO 18033-2.
 * @deprecated use RSAKEMGenerator, RSAKEMExtractor
 */
public partial class RsaKeyEncapsulation : IKeyEncapsulation {
	private IDerivationFunction kdf;

	private SecureRandom rnd;

	private RsaKeyParameters key;

	/*
	 * Set up the RSA-KEM.
	 *
	 * @param kdf the key derivation function to be used.
	 * @param rnd the random source for the session key.
	 */
	public RsaKeyEncapsulation(IDerivationFunction kdf, SecureRandom rnd) {
		this.kdf = kdf;
		this.rnd = rnd;
	}

	/*
	 * Initialise the RSA-KEM.
	 *
	 * @param key the recipient's public (for encryption) or private (for decryption) key.
	 */
	public virtual void Init(ICipherParameters key) {
		if (!(key is RsaKeyParameters)) {
			throw new System.ArgumentException("RSA key required");
		}
		this.key = (RsaKeyParameters)key;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("RSAKem", ConstraintUtils.BitsOfSecurityFor(this.key.Modulus), key, this.key.IsPrivate ? CryptoServicePurpose.DECRYPTION : CryptoServicePurpose.ENCRYPTION));
	}

	/*
	 * Generate and encapsulate a random session key.
	 *
	 * @param out    the output buffer for the encapsulated key.
	 * @param outOff the offset for the output buffer.
	 * @param keyLen the length of the random session key.
	 * @return the random session key.
	 */
	public virtual ICipherParameters Encrypt(byte[] @out, int outOff, int keyLen) {
		if (key.IsPrivate) {
			throw new System.ArgumentException("Public key required for encryption");
		}
		RsakemGenerator kemGen = new RsakemGenerator(keyLen, kdf, rnd);
		ISecretWithEncapsulation secEnc = kemGen.GenerateEncapsulated(key);
		byte[] encLen = secEnc.GetEncapsulation();
		JavaSystem.Arraycopy(encLen, 0, @out, outOff, encLen.Length);
		return new KeyParameter(secEnc.GetSecret());
	}

	/*
	 * Generate and encapsulate a random session key.
	 *
	 * @param out    the output buffer for the encapsulated key.
	 * @param keyLen the length of the random session key.
	 * @return the random session key.
	 */
	public virtual ICipherParameters Encrypt(byte[] @out, int keyLen) {
		return Encrypt(@out, 0, keyLen);
	}

	/*
	 * Decrypt an encapsulated session key.
	 *
	 * @param in     the input buffer for the encapsulated key.
	 * @param inOff  the offset for the input buffer.
	 * @param inLen  the length of the encapsulated key.
	 * @param keyLen the length of the session key.
	 * @return the session key.
	 */
	public virtual ICipherParameters Decrypt(byte[] @in, int inOff, int inLen, int keyLen) {
		if (!key.IsPrivate) {
			throw new System.ArgumentException("Private key required for decryption");
		}
		RsakemExtractor kemGen = new RsakemExtractor(key, keyLen, kdf);
		byte[] secEnc = kemGen.ExtractSecret(Arrays.CopyOfRange(@in, inOff, inOff + inLen));
		return new KeyParameter(secEnc);
	}

	/*
	 * Decrypt an encapsulated session key.
	 *
	 * @param in     the input buffer for the encapsulated key.
	 * @param keyLen the length of the session key.
	 * @return the session key.
	 */
	public virtual ICipherParameters Decrypt(byte[] @in, int keyLen) {
		return Decrypt(@in, 0, @in.Length, keyLen);
	}
}
