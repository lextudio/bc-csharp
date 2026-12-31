namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using PbeKeyEncryptionMethodGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SymmetricKeyUtilities = Org.BouncyCastle.Bcpg.SymmetricKeyUtilities;

/// <summary>A BC lightweight method generator for supporting PBE based encryption operations.</summary>
public partial class BcPbeKeyEncryptionMethodGenerator : PbeKeyEncryptionMethodGenerator {
	/// <summary>
	/// Create a PBE encryption method generator using the provided digest and the default S2K count
	/// for key generation.
	/// </summary>
	/// <param name="passPhrase">the passphrase to use as the primary source of key material.</param>
	/// <param name="s2kDigestCalculator">the digest calculator to use for key calculation.</param>
	public BcPbeKeyEncryptionMethodGenerator(char[] passPhrase, IPgpDigestCalculator s2kDigestCalculator) : base(passPhrase, s2kDigestCalculator) {
	}

	/// <summary>
	/// Create a PBE encryption method generator using the default SHA-1 digest and the default S2K
	/// count for key generation.
	/// </summary>
	/// <param name="passPhrase">the passphrase to use as the primary source of key material.</param>
	public BcPbeKeyEncryptionMethodGenerator(char[] passPhrase) : this(passPhrase, new Sha1pgpDigestCalculator()) {
	}

	/// <summary>Create a PBE encryption method generator using Argon2 for S2K key generation.</summary>
	/// <param name="passPhrase">passphrase</param>
	/// <param name="argon2Params">parameters for argon2</param>
	public BcPbeKeyEncryptionMethodGenerator(char[] passPhrase, S2k.Argon2Params argon2Params) : base(passPhrase, argon2Params, new BcPgps2kCalculator()) {
	}

	/// <summary>
	/// Create a PBE encryption method generator using the provided calculator and S2K count for key
	/// generation.
	/// </summary>
	/// <param name="passPhrase">the passphrase to use as the primary source of key material.</param>
	/// <param name="s2kDigestCalculator">the digest calculator to use for key calculation.</param>
	/// <param name="s2kCount">the single byte <see cref="S2k"/> count to use.</param>
	public BcPbeKeyEncryptionMethodGenerator(char[] passPhrase, IPgpDigestCalculator s2kDigestCalculator, int s2kCount) : base(passPhrase, s2kDigestCalculator, s2kCount) {
	}

	/// <summary>
	/// Create a PBE encryption method generator using the default SHA-1 digest calculator and a S2K
	/// count other than the default for key generation.
	/// </summary>
	/// <param name="passPhrase">the passphrase to use as the primary source of key material.</param>
	/// <param name="s2kCount">the single byte <see cref="S2k"/> count to use.</param>
	public BcPbeKeyEncryptionMethodGenerator(char[] passPhrase, int s2kCount) : base(passPhrase, new Sha1pgpDigestCalculator(), s2kCount) {
	}

	public override PbeKeyEncryptionMethodGenerator SetSecureRandom(SecureRandom random) {
		base.SetSecureRandom(random);
		return this;
	}

	protected override byte[] EncryptSessionInfo(int encAlgorithm, byte[] key, byte[] sessionInfo) {
		try {
			IBlockCipher engine = BcImplProvider.CreateBlockCipher(encAlgorithm);
			return BcUtil.ProcessBufferedBlockCipher(true, engine, key, new byte[engine.GetBlockSize()], sessionInfo, 0, sessionInfo.Length);
		}
		catch (InvalidCipherTextException e) {
			throw new PgpException("encryption failed: " + e.Message, e);
		}
	}

	protected override byte[] GenerateV6KEK(int kekAlgorithm, byte[] ikm, byte[] info) {
		return BcAeadUtil.GenerateHKDFBytes(ikm, null, info, SymmetricKeyUtilities.GetKeyLengthInOctets((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(kekAlgorithm)));
	}

	protected override byte[] GetEskAndTag(int kekAlgorithm, int aeadAlgorithm, byte[] sessionKey, byte[] key, byte[] iv, byte[] info) {
		return BcAeadUtil.ProcessAEADData(true, kekAlgorithm, aeadAlgorithm, key, iv, info, sessionKey, 0, sessionKey.Length, BcAeadUtil.GetEskAndTagErrorMessage);
	}
}
