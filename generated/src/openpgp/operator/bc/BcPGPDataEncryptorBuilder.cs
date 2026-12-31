namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AeadUtilities = Org.BouncyCastle.Bcpg.AeadUtilities;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BufferedBlockCipher = Org.BouncyCastle.Crypto.BufferedBlockCipher;
using CipherOutputStream = Org.BouncyCastle.Crypto.Io.CipherOutputStream;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAeadBlockCipher = Org.BouncyCastle.Crypto.Modes.IAeadBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IPgpDataEncryptor = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataEncryptor;
using IPgpDataEncryptorBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataEncryptorBuilder;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using IPgpaeadDataEncryptor = Org.BouncyCastle.Bcpg.OpenPgp.IPgpaeadDataEncryptor;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using SymmetricKeyUtilities = Org.BouncyCastle.Bcpg.SymmetricKeyUtilities;

/// <summary>
/// <see cref="IPgpDataEncryptorBuilder"/> implementation that uses the Bouncy Castle lightweight API to
/// implement cryptographic primitives.
/// </summary>
public partial class BcPgpDataEncryptorBuilder : IPgpDataEncryptorBuilder {
	private SecureRandom random;

	private bool withIntegrityPacket = true;

	private int encAlgorithm;

	private bool isV5StyleAEAD = true;

	// TODO: change to false in 1.75
	private int aeadAlgorithm = -1;

	private int chunkSize;

	/// <summary>Constructs a new data encryptor builder for a specified cipher type.</summary>
	/// <param name="encAlgorithm">
	/// one of the <see cref="ISymmetricKeyAlgorithmTags">supported symmetric cipher algorithms</see>. May not be <see cref="ISymmetricKeyAlgorithmTags.Null"/>.
	/// </param>
	public BcPgpDataEncryptorBuilder(int encAlgorithm) {
		this.encAlgorithm = encAlgorithm;
		if (encAlgorithm == 0) {
			throw new System.ArgumentException("null cipher specified");
		}
	}

	/// <summary>Sets whether the resulting encrypted data will be protected using an integrity packet.</summary>
	/// <param name="withIntegrityPacket">true if an integrity packet is to be included, false otherwise.</param>
	/// <returns>the current builder.</returns>
	public virtual BcPgpDataEncryptorBuilder SetWithIntegrityPacket(bool withIntegrityPacket) {
		this.withIntegrityPacket = withIntegrityPacket;
		return this;
	}

	public virtual BcPgpDataEncryptorBuilder SetUseV5AEAD() {
		this.isV5StyleAEAD = true;
		return this;
	}

	public virtual BcPgpDataEncryptorBuilder SetUseV6AEAD() {
		this.isV5StyleAEAD = false;
		return this;
	}

	/// <summary>Sets whether the resulting encrypted data will be protected using an AEAD mode.</summary>
	/// <param name="aeadAlgorithm">the AEAD mode to use.</param>
	/// <param name="chunkSize">the size of the chunks to be processed with each nonce.</param>
	/// <returns>builder</returns>
	/// <remarks>
	/// The chunkSize is used as a power of two, result in blocks (1 &lt;&lt; chunkSize) containing data
	/// with an extra 16 bytes for the tag. The minimum chunkSize is 6.
	/// </remarks>
	public virtual BcPgpDataEncryptorBuilder SetWithAEAD(int aeadAlgorithm, int chunkSize) {
		if (encAlgorithm != ISymmetricKeyAlgorithmTags.Aes128 && encAlgorithm != ISymmetricKeyAlgorithmTags.Aes192 && encAlgorithm != ISymmetricKeyAlgorithmTags.Aes256 && encAlgorithm != ISymmetricKeyAlgorithmTags.Camellia128 && encAlgorithm != ISymmetricKeyAlgorithmTags.Camellia192 && encAlgorithm != ISymmetricKeyAlgorithmTags.Camellia256) {
			throw new System.InvalidOperationException("AEAD algorithms can only be used with AES and Camellia");
		}
		if (chunkSize < 6) {
			throw new System.ArgumentException("minimum chunkSize is 6");
		}
		this.aeadAlgorithm = aeadAlgorithm;
		this.chunkSize = chunkSize - 6;
		return this;
	}

	/// <summary>Provide a user defined source of randomness.</summary>
	/// <param name="random">the secure random to be used.</param>
	/// <returns>the current builder.</returns>
	/// <remarks>If no SecureRandom is configured, a default SecureRandom will be used.</remarks>
	public virtual BcPgpDataEncryptorBuilder SetSecureRandom(SecureRandom random) {
		this.random = random;
		return this;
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

	public virtual int ChunkSize {
		get {
			return chunkSize;
		}
	}

	public virtual bool IsV5StyleAEAD {
		get {
			return isV5StyleAEAD;
		}
	}

	public virtual SecureRandom SecureRandom {
		get {
			if (random == null) {
				random = new SecureRandom();
			}
			return random;
		}
	}

	public virtual IPgpDataEncryptor Build(byte[] keyBytes) {
		if (aeadAlgorithm > 0) {
			return new BcPgpDataEncryptorBuilder.MyAeadDataEncryptor(this, keyBytes);
		}
		return new BcPgpDataEncryptorBuilder.MyPgpDataEncryptor(this, keyBytes);
	}

	public virtual IPgpDataEncryptor Build(byte[] key, byte[] salt) {
		// OpenPGP v2 SEIPD (AEAD): derive the message key and IV from the session key and salt
		// (RFC 9580 sec. 5.13.2). Done here, in the operator, so HKDF runs through this builder's
		// (lightweight) crypto stack rather than a provider-agnostic helper.
		byte[] hkdfInfo = SymmetricEncIntegrityPacket.CreateAAData(SymmetricEncIntegrityPacket.Version2, encAlgorithm, aeadAlgorithm, chunkSize);
		int keyLen = SymmetricKeyUtilities.GetKeyLengthInOctets((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm));
		int ivLen = AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm));
		byte[] messageKeyAndIv = BcAeadUtil.GenerateHKDFBytes(key, salt, hkdfInfo, keyLen + ivLen - 8);
		return new BcPgpDataEncryptorBuilder.MyAeadDataEncryptor(this, messageKeyAndIv);
	}

	internal partial class MyPgpDataEncryptor : IPgpDataEncryptor {
		internal readonly BufferedBlockCipher c;

		internal MyPgpDataEncryptor(BcPgpDataEncryptorBuilder outer_, byte[] keyBytes) {
			this.outer_ = outer_;
			IBlockCipher engine = BcImplProvider.CreateBlockCipher(outer_.encAlgorithm);
			try {
				c = BcUtil.CreateStreamCipher(true, engine, outer_.withIntegrityPacket, keyBytes);
			}
			catch (System.ArgumentException e) {
				throw new PgpException("invalid parameters: " + e.Message, e);
			}
		}

		public virtual OutputStream GetOutputStream(OutputStream @out) {
			return new CipherOutputStream(@out, c);
		}

		public virtual IPgpDigestCalculator IntegrityCalculator {
			get {
				if (outer_.withIntegrityPacket) {
					return new Sha1pgpDigestCalculator();
				}
				return null;
			}
		}

		public virtual int BlockSize {
			get {
				return c.BlockSize;
			}
		}

		internal readonly BcPgpDataEncryptorBuilder outer_;
	}

	internal partial class MyAeadDataEncryptor : IPgpaeadDataEncryptor {
		internal readonly bool isV5StyleAEAD;

		internal readonly IAeadBlockCipher c;

		internal readonly byte[] keyBytes;

		internal readonly byte[] iv;

		/// <summary>
		/// Create a new data decryptor using AEAD.
		/// If the OpenPGP v5 style AEAD is used, keyBytes contains the key. The IV is randomly generated.
		/// If however OpenPGP v6 style AEAD is used, keyBytes contains M+N-8 bytes.
		/// The first M bytes contain the key, the remaining N-8 bytes contain the IV.
		/// </summary>
		/// <param name="keyBytes">key or key and iv</param>
		/// <exception cref="PgpException"></exception>
		internal MyAeadDataEncryptor(BcPgpDataEncryptorBuilder outer_, byte[] keyBytes) {
			this.outer_ = outer_;
			this.isV5StyleAEAD = keyBytes.Length == SymmetricKeyUtilities.GetKeyLengthInOctets((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(outer_.encAlgorithm));
			if (isV5StyleAEAD) {
				this.keyBytes = keyBytes;
				// V5 has a random IV
				this.iv = new byte[AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)((sbyte)((byte)outer_.aeadAlgorithm)))];
				outer_.SecureRandom.NextBytes(iv);
			}
			else {
				// V6 has the IV appended to the message key, so we need to split it.
				byte[][] keyAndIv = AeadUtilities.SplitMessageKeyAndIv(keyBytes, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(outer_.encAlgorithm), (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(outer_.aeadAlgorithm));
				this.keyBytes = keyAndIv[0];
				this.iv = keyAndIv[1];
			}
			this.c = BcAeadUtil.CreateAEADCipher(outer_.encAlgorithm, outer_.aeadAlgorithm);
		}

		public virtual OutputStream GetOutputStream(OutputStream @out) {
			try {
				return new BcAeadUtil.PgpAeadOutputStream(isV5StyleAEAD, @out, c, new KeyParameter(keyBytes), iv, outer_.encAlgorithm, outer_.aeadAlgorithm, outer_.chunkSize);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw Exceptions.IllegalStateException("unable to process stream", e);
			}
		}

		public virtual IPgpDigestCalculator IntegrityCalculator {
			get {
				return null;
			}
		}

		public virtual int BlockSize {
			get {
				return c.UnderlyingCipher.GetBlockSize();
			}
		}

		public virtual int AEADAlgorithm {
			get {
				return outer_.aeadAlgorithm;
			}
		}

		public virtual int ChunkSize {
			get {
				return outer_.chunkSize;
			}
		}

		public virtual byte[] IV {
			get {
				return Arrays.Clone(iv);
			}
		}

		internal readonly BcPgpDataEncryptorBuilder outer_;
	}

	IPgpDataEncryptorBuilder IPgpDataEncryptorBuilder.SetUseV5AEAD() {
		return SetUseV5AEAD();
	}

	IPgpDataEncryptorBuilder IPgpDataEncryptorBuilder.SetUseV6AEAD() {
		return SetUseV6AEAD();
	}

	IPgpDataEncryptorBuilder IPgpDataEncryptorBuilder.SetWithAEAD(int a0, int a1) {
		return SetWithAEAD(a0, a1);
	}

	IPgpDataEncryptorBuilder IPgpDataEncryptorBuilder.SetWithIntegrityPacket(bool a0) {
		return SetWithIntegrityPacket(a0);
	}
}
