namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using AeadUtilities = Org.BouncyCastle.Bcpg.AeadUtilities;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ContainedPacket = Org.BouncyCastle.Bcpg.ContainedPacket;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SymmetricKeyEncSessionPacket = Org.BouncyCastle.Bcpg.SymmetricKeyEncSessionPacket;

/// <summary>PGP style PBE encryption method.</summary>
/// <remarks>
/// <para>
/// A pass phrase is used to generate an encryption key using the PGP <see cref="S2k">string-to-key</see>
/// method.
/// </para><para>
/// Note that the iteration count provided to this method is a single byte as described by the
/// <see cref="S2k"/> algorithm, and the actual iteration count ranges exponentially from
/// <c>0x01</c> == 1088 to <c>0xFF</c> == 65,011,712.
/// </para>
/// </remarks>
public abstract partial class PbeKeyEncryptionMethodGenerator : IPgpKeyEncryptionMethodGenerator {
	private char[] passPhrase;

	private IPgpDigestCalculator s2kDigestCalculator;

	private IPgps2kCalculator s2kCalculator;

	private S2k s2k;

	private SecureRandom random;

	private int s2kCount;

	private int wrapAlg = -1;

	/// <summary>
	/// Construct a PBE key generator using the default iteration count (<c>0x60</c> == 65536
	/// iterations).
	/// </summary>
	/// <param name="passPhrase">the pass phrase to encrypt with.</param>
	/// <param name="s2kDigestCalculator">a digest calculator to use in the string-to-key function.</param>
	protected PbeKeyEncryptionMethodGenerator(char[] passPhrase, IPgpDigestCalculator s2kDigestCalculator) : this(passPhrase, s2kDigestCalculator, 0x60) {
	}

	/// <summary>Construct a PBE key generator using Argon2 as S2K mechanism.</summary>
	/// <param name="passPhrase">passphrase</param>
	/// <param name="params">argon2 parameters</param>
	protected PbeKeyEncryptionMethodGenerator(char[] passPhrase, S2k.Argon2Params @params) : this(passPhrase, @params, null) {
	}

	/// <summary>Construct a PBE key generator using Argon2 as S2K mechanism.</summary>
	/// <param name="passPhrase">passphrase</param>
	/// <param name="params">argon2 parameters</param>
	/// <param name="s2kCalculator">the calculator to use for the Argon2 key derivation.</param>
	protected PbeKeyEncryptionMethodGenerator(char[] passPhrase, S2k.Argon2Params @params, IPgps2kCalculator s2kCalculator) {
		this.passPhrase = passPhrase;
		this.s2k = new S2k(@params);
		this.s2kCalculator = s2kCalculator;
	}

	/// <summary>Construct a PBE key generator using a specific iteration level.</summary>
	/// <param name="passPhrase">the pass phrase to encrypt with.</param>
	/// <param name="s2kDigestCalculator">a digest calculator to use in the string-to-key function.</param>
	/// <param name="s2kCount">
	/// a single byte <see cref="S2k"/> iteration count specifier, which is translated to
	///                            an actual iteration count by the S2K class.
	/// </param>
	protected PbeKeyEncryptionMethodGenerator(char[] passPhrase, IPgpDigestCalculator s2kDigestCalculator, int s2kCount) {
		this.passPhrase = passPhrase;
		this.s2kCalculator = new PgpUtilities.HashBasedS2kCalculator(s2kDigestCalculator);
		if (s2kCount < 0 || s2kCount > 0xff) {
			throw new System.ArgumentException("s2kCount value outside of range 0 to 255.");
		}
		this.s2kCount = s2kCount;
	}

	/// <summary>Sets a user defined source of randomness.</summary>
	/// <returns>the current generator.</returns>
	/// <remarks>If no SecureRandom is configured, a default SecureRandom will be used.</remarks>
	public virtual PbeKeyEncryptionMethodGenerator SetSecureRandom(SecureRandom random) {
		this.random = random;
		return this;
	}

	/// <summary>
	/// Set a specific algorithm to be used where this PBE method generator is
	/// used to wrap a session key for encrypting data, rather than providing the
	/// encryption key for the data.
	/// </summary>
	/// <returns>the current generator.</returns>
	/// <remarks>
	/// The default wrapping algorithm is the same algorithm as the one specified for
	/// data encryption with the PGPEncryptedDataGenerator used.
	/// </remarks>
	public virtual PbeKeyEncryptionMethodGenerator SetSessionKeyWrapperAlgorithm(int wrapAlg) {
		this.wrapAlg = wrapAlg;
		return this;
	}

	/// <summary>Return the key wrapping algorithm this PBE key method is associated with.</summary>
	/// <param name="defaultWrapAlg">the default wrapping algorithm if none was set.</param>
	/// <returns>
	/// the PBE method's wrapping algorithm, defaultWrapAlg is setSessionKeyWrapperAlgorithm was not called.
	/// </returns>
	public virtual int GetSessionKeyWrapperAlgorithm(int defaultWrapAlg) {
		if (wrapAlg < 0) {
			return defaultWrapAlg;
		}
		return wrapAlg;
	}

	/// <summary>
	/// Generate a key for a symmetric encryption algorithm using the PBE configuration in this
	/// method.
	/// </summary>
	/// <param name="encAlgorithm">
	/// the <see cref="ISymmetricKeyAlgorithmTags">encryption algorithm</see> to generate
	///                     the key for.
	/// </param>
	/// <returns>the bytes of the generated key.</returns>
	/// <exception cref="PgpException">if an error occurs performing the string-to-key generation.</exception>
	public virtual byte[] GetKey(int encAlgorithm) {
		if (s2k == null) {
			byte[] iv = new byte[8];
			if (random == null) {
				random = new SecureRandom();
			}
			random.NextBytes(iv);
			s2k = new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(s2kCalculator.GetType()), iv, s2kCount);
		}
		return PgpUtilities.MakeKeyFromPassPhrase(s2kCalculator, encAlgorithm, s2k, passPhrase);
	}

	/// <summary>
	/// Generates a version 4 Symmetric-Key-Encrypted-Session-Key (SKESK) packet, encoding the encrypted
	/// session-key for this method.
	/// SKESKv4 packets are used by Symmetrically-Encrypted-Integrity-Protected-Data (SEIPD) packets
	/// of version 1, or by (deprecated) Symmetrically-Encrypted-Data (SED) packets.
	/// </summary>
	/// <param name="sessionKey">session data generated by the encrypted data generator.</param>
	/// <returns>a packet encoding the provided information and the configuration of this instance.</returns>
	/// <exception cref="PgpException">if an error occurs constructing the packet.</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-4-symmetric-key-enc"/>
	/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-02.html#section-5.3-8"/>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-6-symmetric-key-enc"/>
	/// <remarks>
	/// <para>
	/// Generates a version 5 Symmetric-Key-Encrypted-Session-Key (SKESK) packet, encoding the encrypted
	/// session-key for this method.
	/// SKESKv5 packets are used with <see cref="AeadEncDataPacket">OCB-Encrypted Data (OED) packets</see>
	/// only.
	/// AEAD algorithm ID (MUST be <see cref="IAeadAlgorithmTags.Ocb"/>)
	/// </para><para>
	/// Generates a version 6 Symmetric-Key-Encrypted-Session-Key (SKESK) packet, encoding the encrypted
	/// session-key for this method.
	/// SKESKv6 packets are used with Symmetrically-Encrypted Integrity-Protected Data (SEIPD) packets of
	/// version 2 only.
	/// A SKESKv6 packet MUST NOT precede a SEIPDv1, OED or SED packet.</para>
	/// </remarks>
	public virtual ContainedPacket Generate(IPgpDataEncryptorBuilder dataEncryptorBuilder, byte[] sessionKey) {
		int kekAlgorithm = GetSessionKeyWrapperAlgorithm(dataEncryptorBuilder.Algorithm);
		if (dataEncryptorBuilder.AeadAlgorithm <= 0) {
			if (sessionKey == null) {
				return SymmetricKeyEncSessionPacket.CreateV4Packet((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(kekAlgorithm), s2k, null);
			}
			byte[] key = GetKey(kekAlgorithm);
			return SymmetricKeyEncSessionPacket.CreateV4Packet((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(kekAlgorithm), s2k, EncryptSessionInfo(kekAlgorithm, key, Arrays.Prepend(sessionKey, (byte)dataEncryptorBuilder.Algorithm)));
		}
		else {
			int aeadAlgorithm = dataEncryptorBuilder.AeadAlgorithm;
			int version = dataEncryptorBuilder.IsV5StyleAEAD ? SymmetricKeyEncSessionPacket.Version5 : SymmetricKeyEncSessionPacket.Version6;
			byte[] ikm = GetKey(kekAlgorithm);
			byte[] info = new byte[] { unchecked((byte)(0xC3)), (byte)version, (byte)kekAlgorithm, (byte)aeadAlgorithm };
			if (version == 6) {
				ikm = GenerateV6KEK(kekAlgorithm, ikm, info);
				// ikm is kek
			}
			byte[] iv = new byte[AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm))];
			random.NextBytes(iv);
			int tagLen = AeadUtilities.GetAuthTagLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm));
			byte[] eskAndTag = GetEskAndTag(kekAlgorithm, aeadAlgorithm, sessionKey, ikm, iv, info);
			byte[] esk = Arrays.CopyOfRange(eskAndTag, 0, eskAndTag.Length - tagLen);
			byte[] tag = Arrays.CopyOfRange(eskAndTag, esk.Length, eskAndTag.Length);
			if (version == SymmetricKeyEncSessionPacket.Version5) {
				return SymmetricKeyEncSessionPacket.CreateV5Packet((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(kekAlgorithm), (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm), iv, s2k, esk, tag);
			}
			else {
				return SymmetricKeyEncSessionPacket.CreateV6Packet((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(kekAlgorithm), (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm), iv, s2k, esk, tag);
			}
		}
	}

	protected abstract byte[] EncryptSessionInfo(int encAlgorithm, byte[] key, byte[] sessionInfo);

	protected abstract byte[] GetEskAndTag(int kekAlgorithm, int aeadAlgorithm, byte[] sessionKey, byte[] key, byte[] iv, byte[] info);

	protected abstract byte[] GenerateV6KEK(int kekAlgorithm, byte[] ikm, byte[] info);
}
