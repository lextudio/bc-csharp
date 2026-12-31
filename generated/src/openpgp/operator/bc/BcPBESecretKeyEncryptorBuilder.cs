namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using PbeSecretKeyEncryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyEncryptor;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class BcPbeSecretKeyEncryptorBuilder {
	private int encAlgorithm;

	private IPgpDigestCalculator s2kDigestCalculator;

	private SecureRandom random;

	private int s2kCount = 0x60;

	public BcPbeSecretKeyEncryptorBuilder(int encAlgorithm) : this(encAlgorithm, new Sha1pgpDigestCalculator()) {
	}

	/// <summary>Create an SecretKeyEncryptorBuilder with the S2K count different to the default of 0x60.</summary>
	/// <param name="encAlgorithm">encryption algorithm to use.</param>
	/// <param name="s2kCount">iteration count to use for S2K function.</param>
	public BcPbeSecretKeyEncryptorBuilder(int encAlgorithm, int s2kCount) : this(encAlgorithm, new Sha1pgpDigestCalculator(), s2kCount) {
	}

	/// <summary>
	/// Create a builder which will make encryptors using the passed in digest calculator. If a MD5 calculator is
	/// passed in the builder will assume the encryptors are for use with version 3 keys.
	/// </summary>
	/// <param name="encAlgorithm">encryption algorithm to use.</param>
	/// <param name="s2kDigestCalculator">digest calculator to use.</param>
	public BcPbeSecretKeyEncryptorBuilder(int encAlgorithm, IPgpDigestCalculator s2kDigestCalculator) : this(encAlgorithm, s2kDigestCalculator, 0x60) {
	}

	/// <summary>
	/// Create an SecretKeyEncryptorBuilder with the S2k count different to the default of 0x60, and the S2K digest
	/// different from SHA-1.
	/// </summary>
	/// <param name="encAlgorithm">encryption algorithm to use.</param>
	/// <param name="s2kDigestCalculator">digest calculator to use.</param>
	/// <param name="s2kCount">iteration count to use for S2K function.</param>
	public BcPbeSecretKeyEncryptorBuilder(int encAlgorithm, IPgpDigestCalculator s2kDigestCalculator, int s2kCount) {
		this.encAlgorithm = encAlgorithm;
		this.s2kDigestCalculator = s2kDigestCalculator;
		if (s2kCount < 0 || s2kCount > 0xff) {
			throw new System.ArgumentException("s2KCount value outside of range 0 to 255.");
		}
		this.s2kCount = s2kCount;
	}

	/// <summary>Provide a user defined source of randomness.</summary>
	/// <param name="random">the secure random to be used.</param>
	/// <returns>the current builder.</returns>
	public virtual BcPbeSecretKeyEncryptorBuilder SetSecureRandom(SecureRandom random) {
		this.random = random;
		return this;
	}

	internal sealed class PbeSecretKeyEncryptor_1 : PbeSecretKeyEncryptor {
		internal PbeSecretKeyEncryptor_1(BcPbeSecretKeyEncryptorBuilder outer_, int base0_, IPgpDigestCalculator base1_, int base2_, SecureRandom base3_, char[] base4_) : base(base0_, base1_, base2_, base3_, base4_) {
			this.outer_ = outer_;
		}

		internal byte[] iv;

		public override byte[] EncryptKeyData(byte[] key, byte[] keyData, int keyOff, int keyLen) {
			return EncryptKeyData(key, null, keyData, keyOff, keyLen);
		}

		public override byte[] EncryptKeyData(byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen) {
			try {
				IBlockCipher engine = BcImplProvider.CreateBlockCipher(this.encAlgorithm);
				if (iv != null) {
					// to deal with V3 key encryption
					this.iv = iv;
				}
				else {
					if (this.random == null) {
						this.random = new SecureRandom();
					}
					this.iv = iv = new byte[engine.GetBlockSize()];
					this.random.NextBytes(iv);
				}
				return BcUtil.ProcessBufferedBlockCipher(true, engine, key, iv, keyData, keyOff, keyLen);
			}
			catch (InvalidCipherTextException e) {
				throw new PgpException("decryption failed: " + e.Message, e);
			}
		}

		public override byte[] CipherIV {
			get {
				return iv;
			}
		}

		internal readonly BcPbeSecretKeyEncryptorBuilder outer_;
	}

	public virtual PbeSecretKeyEncryptor Build(char[] passPhrase) {
		if (this.random == null) {
			this.random = new SecureRandom();
		}
		return new PbeSecretKeyEncryptor_1(this, encAlgorithm, s2kDigestCalculator, s2kCount, this.random, passPhrase);
	}
}
