namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ContainedPacket = Org.BouncyCastle.Bcpg.ContainedPacket;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using MPInteger = Org.BouncyCastle.Bcpg.MPInteger;
using Properties = Org.BouncyCastle.Utilities.Properties;
using PublicKeyEncSessionPacket = Org.BouncyCastle.Bcpg.PublicKeyEncSessionPacket;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;

/// <summary>
/// Abstract generator class for encryption methods that produce PKESK (public-key encrypted session key) packets.
/// PKESKs are used when encrypting a message for a recipients public key.
/// The purpose of this class is to allow subclasses to decide, which implementation to use.
/// </summary>
public abstract partial class PublicKeyKeyEncryptionMethodGenerator : IPgpKeyEncryptionMethodGenerator {
	public const string SessionKeyObfuscationProperty = "org.bouncycastle.openpgp.session_key_obfuscation";

	public const long WildcardKeyid = 0L;

	/*@
	 * @deprecated use WILDCARD_KEYID
	 */
	public const long Wildcard = 0L;

	public static readonly byte[] WildcardFingerprint = new byte[0];

	private static bool GetSessionKeyObfuscationDefault() {
		// by default we want this to be true.
		return !Properties.IsOverrideSetTo(SessionKeyObfuscationProperty, false);
	}

	private readonly PgpPublicKey pubKey;

	protected bool sessionKeyObfuscation;

	protected bool useWildcardRecipient;

	protected PublicKeyKeyEncryptionMethodGenerator(PgpPublicKey pubKey) {
		switch (((int)pubKey.Algorithm)) {
		case IPublicKeyAlgorithmTags.RsaEncrypt:
		case IPublicKeyAlgorithmTags.RsaGeneral:
		case IPublicKeyAlgorithmTags.ElgamalEncrypt:
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
		case IPublicKeyAlgorithmTags.Ecdh:
		case IPublicKeyAlgorithmTags.X25519:
		case IPublicKeyAlgorithmTags.X448:
			break;
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			// RFC 9980 sec. 4.3.2: ML-KEM-768+X25519 with v4 or v6 keys, ML-KEM-1024+X448 with v6 keys only
			if (!PublicKeyUtils.IsAlgorithmAllowedForKeyVersion(((int)pubKey.Algorithm), pubKey.Version)) {
				throw new System.ArgumentException("public key algorithm " + ((int)pubKey.Algorithm) + " MUST NOT be used with a version " + pubKey.Version + " key (RFC 9980 sec. 4.3.2).");
			}
			break;
		case IPublicKeyAlgorithmTags.RsaSign:
			throw new System.ArgumentException("Can't use an RSA_SIGN key for encryption.");
		case IPublicKeyAlgorithmTags.Dsa:
			throw new System.ArgumentException("Can't use DSA for encryption.");
		case IPublicKeyAlgorithmTags.Ecdsa:
			throw new System.ArgumentException("Can't use ECDSA for encryption.");
		case IPublicKeyAlgorithmTags.Ed448:
		case IPublicKeyAlgorithmTags.Ed25519:
		case IPublicKeyAlgorithmTags.EddsaLegacy:
			throw new System.ArgumentException("Can't use EdDSA for encryption.");
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			throw new System.ArgumentException("Can't use ML-DSA + EdDSA for encryption.");
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			throw new System.ArgumentException("Can't use SLH-DSA for encryption.");
		default:
			throw new System.ArgumentException("unknown asymmetric algorithm: " + ((int)pubKey.Algorithm));
		}
		this.pubKey = pubKey;
		this.sessionKeyObfuscation = GetSessionKeyObfuscationDefault();
	}

	/// <summary>
	/// Return the public key algorithm of the recipient key this generator encrypts the session key for.
	/// </summary>
	/// <value><see cref="IPublicKeyAlgorithmTags">public key algorithm id</see> of the recipient key</value>
	public virtual int PublicKeyAlgorithm {
		get {
			return ((int)pubKey.Algorithm);
		}
	}

	/// <summary>
	/// Controls whether to obfuscate the size of ECDH session keys using extra padding where necessary.
	/// </summary>
	/// <returns>the current generator.</returns>
	/// <remarks>
	/// The default behaviour can be configured using the system property
	/// "org.bouncycastle.openpgp.session_key_obfuscation", or else it will default to enabled.
	/// </remarks>
	public virtual PublicKeyKeyEncryptionMethodGenerator SetSessionKeyObfuscation(bool enabled) {
		this.sessionKeyObfuscation = enabled;
		return this;
	}

	/// <summary>Controls whether the recipient key ID/fingerprint is hidden (replaced by a wildcard value).</summary>
	/// <param name="enabled">boolean</param>
	/// <returns>this</returns>
	/// <remarks>
	/// Deprecated. use <see cref="PublicKeyKeyEncryptionMethodGenerator.SetUseWildcardRecipient"/> instead
	/// TODO: Remove in a future release
	/// </remarks>
	public virtual PublicKeyKeyEncryptionMethodGenerator SetUseWildcardKeyID(bool enabled) {
		return SetUseWildcardRecipient(enabled);
	}

	/// <summary>Controls whether the recipient key ID/fingerprint is hidden (replaced by a wildcard value).</summary>
	/// <param name="enabled">boolean</param>
	/// <returns>this</returns>
	public virtual PublicKeyKeyEncryptionMethodGenerator SetUseWildcardRecipient(bool enabled) {
		this.useWildcardRecipient = enabled;
		return this;
	}

	public virtual byte[][] EncodeEncryptedSessionInfo(byte[] encryptedSessionInfo) {
		byte[][] data;
		switch (((int)pubKey.Algorithm)) {
		case IPublicKeyAlgorithmTags.RsaEncrypt:
		case IPublicKeyAlgorithmTags.RsaGeneral:
			data = new byte[1][];
			data[0] = ConvertToEncodedMPI(encryptedSessionInfo);
			break;
		case IPublicKeyAlgorithmTags.ElgamalEncrypt:
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
			byte[] b1 = new byte[encryptedSessionInfo.Length / 2];
			byte[] b2 = new byte[encryptedSessionInfo.Length / 2];
			JavaSystem.Arraycopy(encryptedSessionInfo, 0, b1, 0, b1.Length);
			JavaSystem.Arraycopy(encryptedSessionInfo, b1.Length, b2, 0, b2.Length);
			data = new byte[2][];
			data[0] = ConvertToEncodedMPI(b1);
			data[1] = ConvertToEncodedMPI(b2);
			break;
		case IPublicKeyAlgorithmTags.Ecdh:
		case IPublicKeyAlgorithmTags.X448:
		case IPublicKeyAlgorithmTags.X25519:
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			data = new byte[1][];
			data[0] = encryptedSessionInfo;
			break;
		default:
			throw new PgpException("unknown asymmetric algorithm: " + ((int)pubKey.Algorithm));
		}
		return data;
	}

	private byte[] ConvertToEncodedMPI(byte[] encryptedSessionInfo) {
		try {
			return (new MPInteger(new BigInteger(1, encryptedSessionInfo))).GetEncoded();
		}
		catch (System.IO.IOException e) {
			throw new PgpException("Invalid MPI encoding: " + e.Message, e);
		}
	}

	/// <summary>
	/// Generate a Public-Key Encrypted Session-Key (PKESK) packet of version 3.
	/// PKESKv3 packets are used with Symmetrically-Encrypted-Integrity-Protected Data (SEIPD) packets of
	/// version 1 or with Symmetrically-Encrypted Data (SED) packets and MUST NOT be used with SEIPDv2 packets.
	/// PKESKv3 packets are used with keys that do not support <see cref="Features.FeatureSeipdV2"/>
	/// or as a fallback.
	/// </summary>
	/// <param name="sessionKey">session-key algorithm id + session-key + checksum</param>
	/// <returns>PKESKv6 or v3 packet</returns>
	/// <exception cref="PgpException">if the PKESK packet cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-6-public-key-encryp"/>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-3-public-key-encryp"/>
	/// <remarks>
	/// Generate a Public-Key Encrypted Session-Key (PKESK) packet of version 6.
	/// PKESKv6 packets are used with Symmetrically-Encrypted Integrity-Protected Data (SEIPD) packets
	/// of version 2 only.
	/// PKESKv6 packets are used with keys that support <see cref="Features.FeatureSeipdV2"/>.
	/// </remarks>
	public virtual ContainedPacket Generate(IPgpDataEncryptorBuilder dataEncryptorBuilder, byte[] sessionKey) {
		if (dataEncryptorBuilder.AeadAlgorithm <= 0 || dataEncryptorBuilder.IsV5StyleAEAD) {
			long keyId;
			if (useWildcardRecipient) {
				keyId = WildcardKeyid;
			}
			else {
				keyId = pubKey.KeyId;
			}
			byte[] encryptedSessionInfo = EncryptSessionInfo(pubKey, sessionKey, (byte)dataEncryptorBuilder.Algorithm, true);
			byte[][] encodedEncSessionInfo = EncodeEncryptedSessionInfo(encryptedSessionInfo);
			return PublicKeyEncSessionPacket.CreateV3PKESKPacket(keyId, ((int)pubKey.Algorithm), encodedEncSessionInfo);
		}
		else {
			byte[] keyFingerprint;
			int keyVersion;
			if (useWildcardRecipient) {
				keyFingerprint = WildcardFingerprint;
				keyVersion = 0;
			}
			else {
				keyFingerprint = pubKey.Fingerprint;
				keyVersion = pubKey.Version;
			}
			// In V6, do not include the symmetric-key algorithm in the session-info
			byte[] encryptedSessionInfo = EncryptSessionInfo(pubKey, sessionKey, (byte)dataEncryptorBuilder.Algorithm, false);
			byte[][] encodedEncSessionInfo = EncodeEncryptedSessionInfo(encryptedSessionInfo);
			return PublicKeyEncSessionPacket.CreateV6PKESKPacket(keyVersion, keyFingerprint, ((int)pubKey.Algorithm), encodedEncSessionInfo);
		}
	}

	protected virtual byte[] CreateSessionInfo(byte algorithm, byte[] keyBytes) {
		byte[] sessionInfo;
		if (algorithm != 0) {
			sessionInfo = new byte[keyBytes.Length + 3];
			sessionInfo[0] = algorithm;
			JavaSystem.Arraycopy(keyBytes, 0, sessionInfo, 1, keyBytes.Length);
			AddCheckSum(sessionInfo, 1);
		}
		else {
			sessionInfo = new byte[keyBytes.Length + 2];
			JavaSystem.Arraycopy(keyBytes, 0, sessionInfo, 0, keyBytes.Length);
			AddCheckSum(sessionInfo, 0);
		}
		return sessionInfo;
	}

	private void AddCheckSum(byte[] sessionInfo, int pos) {
		int check = 0;
		for (int i = pos; i != sessionInfo.Length - 2; i++) {
			check += sessionInfo[i] & 0xff;
		}
		sessionInfo[sessionInfo.Length - 2] = (byte)(check >> 8);
		sessionInfo[sessionInfo.Length - 1] = (byte)check;
	}

	/// <summary>Encrypt a session key using the recipients public key.</summary>
	/// <param name="pubKey">recipients public key</param>
	/// <param name="sessionKey">session-key</param>
	/// <param name="symAlgId">for v3: session key algorithm ID; for v6: 0</param>
	/// <returns>encrypted session info</returns>
	/// <exception cref="PgpException"></exception>
	protected abstract byte[] EncryptSessionInfo(PgpPublicKey pubKey, byte[] sessionKey, byte symAlgId, bool isV3);

	protected static byte[] GetSessionInfo(byte[] ephPubEncoding, byte optSymKeyAlgorithm, byte[] wrappedSessionKey) {
		int len = ephPubEncoding.Length + wrappedSessionKey.Length + (optSymKeyAlgorithm == 0 ? 1 : 2);
		byte[] @out = new byte[len];
		// ephemeral pub key
		JavaSystem.Arraycopy(ephPubEncoding, 0, @out, 0, ephPubEncoding.Length);
		// len of two/one next fields
		@out[ephPubEncoding.Length] = (byte)(len - ephPubEncoding.Length - 1);
		// sym key alg
		if (optSymKeyAlgorithm != 0) {
			@out[ephPubEncoding.Length + 1] = optSymKeyAlgorithm;
		}
		// wrapped session key
		JavaSystem.Arraycopy(wrappedSessionKey, 0, @out, len - wrappedSessionKey.Length, wrappedSessionKey.Length);
		return @out;
	}
}
