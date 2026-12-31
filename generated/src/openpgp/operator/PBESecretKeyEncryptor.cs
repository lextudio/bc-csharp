namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>Class responsible for encrypting secret key material or data packets using a passphrase.</summary>
/// <remarks>
/// <para>
/// RFC9580 recommends the following S2K specifiers + usages:
///
///     S2K Specifier
///     S2K Usage
///     Note
///
///     <see cref="S2k.Argon2"/>
///     <see cref="SecretKeyPacket.UsageAead"/>
///     RECOMMENDED; Argon2 MUST be used with AEAD
///
///     <see cref="S2k.SaltedAndIterated"/>
///     <see cref="SecretKeyPacket.UsageSha1"/>
///     MAY be used if Argon2 is not available; Take care to use high octet count + strong passphrase
///
///     none
///     <see cref="SecretKeyPacket.UsageNone"/>
///     Unprotected
///
/// </para><para>
/// Additionally, implementations MAY use the following combinations with caution:
///
///     S2K Specifier
///     S2K Usage
///     Note
///
///     <see cref="S2k.SaltedAndIterated"/>
///     <see cref="SecretKeyPacket.UsageAead"/>
///     Does not provide memory hardness
///
///     <see cref="S2k.Simple"/>
///     <see cref="SecretKeyPacket.UsageSha1"/>
///     Only for reading secret keys in backwards compatibility mode
///
/// </para>
/// </remarks>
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

	public virtual int Algorithm {
		get {
			return encAlgorithm;
		}
	}

	public virtual int AeadAlgorithm {
		get {
			return aeadAlgorithm;
		}
	}

	public virtual int HashAlgorithm {
		get {
			if (s2kCalculator is PgpUtilities.HashBasedS2kCalculator) {
				return s2kCalculator.GetType();
			}
			return -1;
		}
	}

	public virtual byte[] Key {
		get {
			return PgpUtilities.MakeKeyFromPassPhrase(s2kCalculator, encAlgorithm, s2k, passPhrase);
		}
	}

	public virtual S2k S2K {
		get {
			return s2k;
		}
	}

	/// <summary>Key encryption method invoked for V4 keys and greater.</summary>
	/// <param name="keyData">raw key data</param>
	/// <param name="keyOff">offset into raw key data</param>
	/// <param name="keyLen">length of key data to use.</param>
	/// <returns>an encryption of the passed in keyData.</returns>
	/// <exception cref="PgpException">on error in the underlying encryption process.</exception>
	public virtual byte[] EncryptKeyData(byte[] keyData, int keyOff, int keyLen) {
		if (s2k == null) {
			byte[] iv = new byte[8];
			random.NextBytes(iv);
			s2k = new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(s2kCalculator.GetType()), iv, s2kCount);
		}
		return EncryptKeyData(this.Key, keyData, keyOff, keyLen);
	}

	public abstract byte[] EncryptKeyData(byte[] key, byte[] keyData, int keyOff, int keyLen);

	/// <summary>Encrypt the passed in keyData using the key and the iv provided.</summary>
	/// <remarks>This method is only used for processing version 3 keys.</remarks>
	public virtual byte[] EncryptKeyData(byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen) {
		throw new PgpException("encryption of version 3 keys not supported.");
	}

	public abstract byte[] CipherIV { get; }
}
