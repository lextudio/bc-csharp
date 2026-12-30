namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Class responsible for encrypting secret key material or data packets using a passphrase.
 * <p>
 * RFC9580 recommends the following S2K specifiers + usages:
 * <table border="1">
 * <tr>
 *     <th>S2K Specifier</th>
 *     <th>S2K Usage</th>
 *     <th>Note</th>
 * </tr>
 * <tr>
 *     <td>{@link S2K#ARGON_2}</td>
 *     <td>{@link org.bouncycastle.bcpg.SecretKeyPacket#USAGE_AEAD}</td>
 *     <td>RECOMMENDED; Argon2 MUST be used with AEAD</td>
 * </tr>
 * <tr>
 *     <td>{@link S2K#SALTED_AND_ITERATED}</td>
 *     <td>{@link org.bouncycastle.bcpg.SecretKeyPacket#USAGE_SHA1}</td>
 *     <td>MAY be used if Argon2 is not available; Take care to use high octet count + strong passphrase</td>
 * </tr>
 * <tr>
 *     <td>none</td>
 *     <td>{@link org.bouncycastle.bcpg.SecretKeyPacket#USAGE_NONE}</td>
 *     <td>Unprotected</td>
 * </tr>
 * </table>
 * <p>
 * Additionally, implementations MAY use the following combinations with caution:
 * <table>
 * <tr>
 *     <th>S2K Specifier</th>
 *     <th>S2K Usage</th>
 *     <th>Note</th>
 * </tr>
 * <tr>
 *     <td>{@link S2K#SALTED_AND_ITERATED}</td>
 *     <td>{@link org.bouncycastle.bcpg.SecretKeyPacket#USAGE_AEAD}</td>
 *     <td>Does not provide memory hardness</td>
 * </tr>
 * <tr>
 *     <td>{@link S2K#SIMPLE}</td>
 *     <td>{@link org.bouncycastle.bcpg.SecretKeyPacket#USAGE_SHA1}</td>
 *     <td>Only for reading secret keys in backwards compatibility mode</td>
 * </tr>
 * </table>
 */
public abstract partial class PbeSecretKeyEncryptor {
	protected int encAlgorithm;

	protected int aeadAlgorithm;

	protected char[] passPhrase;

	protected IPgps2kCalculator s2kCalculator;

	protected int s2kCount;

	protected S2k s2k;

	protected SecureRandom random;

	protected PbeSecretKeyEncryptor(int encAlgorithm, int aeadAlgorithm, S2k.Argon2Params argon2Params, SecureRandom random, char[] passPhrase) : this(encAlgorithm, aeadAlgorithm, argon2Params, null, random, passPhrase) {
	}

	protected PbeSecretKeyEncryptor(int encAlgorithm, int aeadAlgorithm, S2k.Argon2Params argon2Params, IPgps2kCalculator s2kCalculator, SecureRandom random, char[] passPhrase) {
		this.encAlgorithm = encAlgorithm;
		this.aeadAlgorithm = aeadAlgorithm;
		this.passPhrase = passPhrase;
		this.s2k = S2k.Argon2S2k(argon2Params);
		this.s2kCalculator = s2kCalculator;
		this.random = random;
	}

	protected PbeSecretKeyEncryptor(int encAlgorithm, IPgpDigestCalculator s2kDigestCalculator, SecureRandom random, char[] passPhrase) : this(encAlgorithm, s2kDigestCalculator, 0x60, random, passPhrase) {
	}

	protected PbeSecretKeyEncryptor(int encAlgorithm, IPgpDigestCalculator s2kDigestCalculator, int s2kCount, SecureRandom random, char[] passPhrase) {
		this.encAlgorithm = encAlgorithm;
		this.passPhrase = passPhrase;
		this.random = random;
		this.s2kCalculator = new PgpUtilities.HashBasedS2kCalculator(s2kDigestCalculator);
		if (s2kCount < 0 || s2kCount > 0xff) {
			throw new System.ArgumentException("s2kCount value outside of range 0 to 255.");
		}
		this.s2kCount = s2kCount;
	}

	public virtual int GetAlgorithm() {
		return encAlgorithm;
	}

	public virtual int GetAeadAlgorithm() {
		return aeadAlgorithm;
	}

	public virtual int GetHashAlgorithm() {
		if (s2kCalculator is PgpUtilities.HashBasedS2kCalculator) {
			return s2kCalculator.GetType();
		}
		return -1;
	}

	public virtual byte[] GetKey() {
		return PgpUtilities.MakeKeyFromPassPhrase(s2kCalculator, encAlgorithm, s2k, passPhrase);
	}

	public virtual S2k GetS2K() {
		return s2k;
	}

	/*
	 * Key encryption method invoked for V4 keys and greater.
	 *
	 * @param keyData raw key data
	 * @param keyOff  offset into raw key data
	 * @param keyLen  length of key data to use.
	 * @return an encryption of the passed in keyData.
	 * @throws PGPException on error in the underlying encryption process.
	 */
	public virtual byte[] EncryptKeyData(byte[] keyData, int keyOff, int keyLen) {
		if (s2k == null) {
			byte[] iv = new byte[8];
			random.NextBytes(iv);
			s2k = new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(s2kCalculator.GetType()), iv, s2kCount);
		}
		return EncryptKeyData(GetKey(), keyData, keyOff, keyLen);
	}

	public abstract byte[] EncryptKeyData(byte[] key, byte[] keyData, int keyOff, int keyLen);

	/*
	 * Encrypt the passed in keyData using the key and the iv provided.
	 * <p>
	 * This method is only used for processing version 3 keys.
	 * </p>
	 */
	public virtual byte[] EncryptKeyData(byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen) {
		throw new PgpException("encryption of version 3 keys not supported.");
	}

	public abstract byte[] GetCipherIV();
}
