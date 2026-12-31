namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using IBcpgHeaderObject = Org.BouncyCastle.Bcpg.IBcpgHeaderObject;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SymmetricEncDataPacket = Org.BouncyCastle.Bcpg.SymmetricEncDataPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using TeeOutputStream = Org.BouncyCastle.Utilities.IO.TeeOutputStream;

/// <summary>Generator for encrypted objects.</summary>
/// <remarks>
/// <para>
/// A PGPEncryptedDataGenerator is used by configuring one or more <c>encryption methods</c>, and then invoking one of the open functions to create an OutputStream that raw data can
/// be supplied to for encryption:</para>
/// <list type="bullet">
/// <item><description>If the length of the data to be written is known in advance, use
/// <see cref="PgpEncryptedDataGenerator.Open"/> to create a packet containing a single encrypted object.</description></item>
/// <item><description>If the length of the data is unknown, use <see cref="PgpEncryptedDataGenerator.Open"/> to create an
/// packet consisting of a series of encrypted objects (partials).</description></item>
/// </list>
/// <para>
/// Raw data is not typically written directly to the OutputStream obtained from a
/// PGPEncryptedDataGenerator. The OutputStream is usually wrapped by a
/// <see cref="PgpLiteralDataGenerator"/>, and often with a <see cref="PgpCompressedDataGenerator"/> between.
/// </para><para>
/// Once plaintext data for encryption has been written to the constructed OutputStream, writing of
/// the encrypted object stream is completed by closing the OutputStream obtained from the
/// <c>open()</c> method, or equivalently invoking <see cref="PgpEncryptedDataGenerator.Close"/> on this generator.
/// </para>
/// </remarks>
public partial class PgpEncryptedDataGenerator : ISymmetricKeyAlgorithmTags, IStreamGenerator {
	// TODO: These seem to belong on the PBE classes. Are they even used now?
	/// <summary>Specifier for SHA-1 S2K PBE generator.</summary>
	public const int S2kSha1 = IHashAlgorithmTags.Sha1;

	/// <summary>Specifier for SHA-224 S2K PBE generator.</summary>
	public const int S2kSha224 = IHashAlgorithmTags.Sha224;

	/// <summary>Specifier for SHA-256 S2K PBE generator.</summary>
	public const int S2kSha256 = IHashAlgorithmTags.Sha256;

	/// <summary>Specifier for SHA-384 S2K PBE generator.</summary>
	public const int S2kSha384 = IHashAlgorithmTags.Sha384;

	/// <summary>Specifier for SHA-512 S2K PBE generator.</summary>
	public const int S2kSha512 = IHashAlgorithmTags.Sha512;

	private BcpgOutputStream pOut;

	private OutputStream cOut;

	private bool useOldFormat = false;

	private IPgpDigestCalculator digestCalc;

	private OutputStream genOut;

	private IPgpDataEncryptorBuilder dataEncryptorBuilder;

	// OpenPGP v6 AEAD uses salt
	private byte[] salt = new byte[32];

	private List<IPgpKeyEncryptionMethodGenerator> methods = new ArrayList<IPgpKeyEncryptionMethodGenerator>();

	private int defAlgorithm;

	// default symmetric key algorithm
	private SecureRandom rand;

	// If true, force generation of a session key, even if we only have a single password-based encryption method
	//  and could therefore use the S2K output as session key directly.
	private bool forceSessionKey = true;

	private PgpEncryptedDataGenerator.ISessionKeyExtractionCallback sessionKeyExtractionCallback = null;

	/// <summary>Base constructor.</summary>
	/// <param name="encryptorBuilder">builder to create actual data encryptor.</param>
	public PgpEncryptedDataGenerator(IPgpDataEncryptorBuilder encryptorBuilder) : this(encryptorBuilder, false) {
	}

	/// <summary>Base constructor with the option to turn on formatting for PGP 2.6.x compatibility.</summary>
	/// <param name="encryptorBuilder">builder to create actual data encryptor.</param>
	/// <param name="oldFormat">PGP 2.6.x compatibility requested.</param>
	public PgpEncryptedDataGenerator(IPgpDataEncryptorBuilder encryptorBuilder, bool oldFormat) {
		this.dataEncryptorBuilder = encryptorBuilder;
		this.useOldFormat = oldFormat;
		this.defAlgorithm = dataEncryptorBuilder.Algorithm;
		this.rand = dataEncryptorBuilder.SecureRandom;
		rand.NextBytes(salt);
	}

	/// <summary>
	/// Some versions of PGP always expect a session key, this will force use
	/// of a session key even if a single PBE encryptor is provided.
	/// </summary>
	/// <param name="forceSessionKey">true if a session key should always be used, default is true.</param>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#section-5.3.1-4"/>
	public virtual void SetForceSessionKey(bool forceSessionKey) {
		this.forceSessionKey = forceSessionKey;
	}

	/// <summary>
	/// Add a key encryption method to be used to encrypt the session data associated with this
	/// encrypted data.
	/// </summary>
	/// <param name="method">key encryption method to use.</param>
	public virtual void AddMethod(IPgpKeyEncryptionMethodGenerator method) {
		methods.Add(method);
	}

	public virtual void SetSessionKeyExtractionCallback(PgpEncryptedDataGenerator.ISessionKeyExtractionCallback callback) {
		this.sessionKeyExtractionCallback = callback;
	}

	/// <summary>Create an OutputStream based on the configured methods.</summary>
	/// <param name="out">the stream to write encrypted packets to.</param>
	/// <param name="length">
	/// the length of the data to be encrypted. Ignored if buffer is non
	///               <c>null</c>.
	/// </param>
	/// <param name="buffer">a buffer to use to buffer and write partial packets.</param>
	/// <returns>the generator's output stream.</returns>
	/// <exception cref="PgpException">
	/// if an error occurs initialising PGP encryption for the configured
	///                               encryption methods.
	/// </exception>
	/// <remarks>
	/// <para>
	/// If the supplied buffer is non <c>null</c> the stream returned will write a sequence of
	/// partial packets, otherwise the length will be used to output a fixed length packet.
	/// </para><para>
	/// The stream created can be closed off by either calling close() on the stream or close() on
	/// the generator. Closing the returned stream does not close off the OutputStream parameter out.</para><para>Throws <c>IOException</c> if an error occurs writing stream header information to the provider
	///                               output stream.</para><para>Throws <c>IllegalStateException</c> if this generator already has an open OutputStream, or no
	///                               <see cref="PgpEncryptedDataGenerator.AddMethod">encryption methods</see> are
	///                               configured.</para>
	/// </remarks>
	private OutputStream Open(OutputStream @out, long length, byte[] buffer) {
		if (cOut != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		if (methods.Size() == 0) {
			throw new System.InvalidOperationException("no encryption methods specified");
		}
		pOut = new BcpgOutputStream(@out, !useOldFormat);
		byte[] sessionKey;
		// session key, either protected by - or directly derived from session key encryption mechanism.
		byte[] sessionInfo = null;
		// sessionKey with prepended alg-id, appended checksum, null indicates direct use of S2K output as sessionKey/messageKey
		bool directS2K = !forceSessionKey && methods.Size() == 1 && methods.Get(0) is PbeKeyEncryptionMethodGenerator;
		// not public key
		bool isV5StyleAEAD = dataEncryptorBuilder.IsV5StyleAEAD;
		//v5
		// OpenPGP v2 SEIPD (a.k.a. v6 AEAD): the message key and IV are derived from the session
		// key and salt rather than using the session key directly.
		bool isV6StyleAEAD = dataEncryptorBuilder.AeadAlgorithm != -1 && !isV5StyleAEAD;
		if (directS2K && !isV6StyleAEAD) {
			sessionKey = ((PbeKeyEncryptionMethodGenerator)methods.Get(0)).GetKey(defAlgorithm);
		}
		else {
			sessionKey = PgpUtil.MakeRandomKey(defAlgorithm, rand);
		}
		if (sessionKeyExtractionCallback != null) {
			sessionKeyExtractionCallback.ExtractSessionKey(new PgpSessionKey(defAlgorithm, sessionKey));
		}
		// For v2 SEIPD the data encryptor derives the message key and IV from the session key and
		// salt through its own crypto stack (RFC 9580 sec. 5.13.2); otherwise the session key is
		// used directly.
		IPgpDataEncryptor dataEncryptor = isV6StyleAEAD ? dataEncryptorBuilder.Build(sessionKey, salt) : dataEncryptorBuilder.Build(sessionKey);
		digestCalc = dataEncryptor.IntegrityCalculator;
		IBcpgHeaderObject encOut;
		if (digestCalc == null && !(dataEncryptor is IPgpaeadDataEncryptor)) {
			// RFC 9980 sec. 4.3.1: the obsolete Symmetrically Encrypted Data packet MUST NOT carry data
			// protected with a PQ(/T) encryption algorithm
			for (int i = 0; i < methods.Size(); i++) {
				IPgpKeyEncryptionMethodGenerator method = (IPgpKeyEncryptionMethodGenerator)methods.Get(i);
				if (method is PublicKeyKeyEncryptionMethodGenerator && PublicKeyUtils.IsPQCAlgorithm(((PublicKeyKeyEncryptionMethodGenerator)method).PublicKeyAlgorithm)) {
					throw new PgpException("public key algorithm " + ((PublicKeyKeyEncryptionMethodGenerator)method).PublicKeyAlgorithm + " MUST NOT be used with the Symmetrically Encrypted Data packet (RFC 9980 sec. 4.3.1) - enable integrity protection or AEAD");
				}
			}
		}
		for (int i = 0; i < methods.Size(); i++) {
			IPgpKeyEncryptionMethodGenerator method = (IPgpKeyEncryptionMethodGenerator)methods.Get(i);
			if (directS2K) {
				pOut.WritePacket(method.Generate(dataEncryptorBuilder, null));
			}
			else {
				pOut.WritePacket(method.Generate(dataEncryptorBuilder, sessionKey));
			}
		}
		try {
			// OpenPGP v5 or v6
			if (dataEncryptor is IPgpaeadDataEncryptor) {
				IPgpaeadDataEncryptor aeadDataEncryptor = (IPgpaeadDataEncryptor)dataEncryptor;
				long ivOrSaltLen;
				// data is encrypted by AEAD Encrypted Data packet (rfc4880bis10), so write v5 SKESK packet
				if (isV5StyleAEAD) {
					byte[] iv = aeadDataEncryptor.IV;
					encOut = new AeadEncDataPacket((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(defAlgorithm), (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadDataEncryptor.AEADAlgorithm), aeadDataEncryptor.ChunkSize, iv);
					ivOrSaltLen = iv.Length;
				}
				else {
					//AEAD(HKDF(S2K(passphrase), info), secrets, packetprefix)
					encOut = SymmetricEncIntegrityPacket.CreateVersion2Packet(defAlgorithm, aeadDataEncryptor.AEADAlgorithm, aeadDataEncryptor.ChunkSize, salt);
					ivOrSaltLen = salt.Length;
				}
				if (buffer == null) {
					long chunkLength = 1L << (aeadDataEncryptor.ChunkSize + 6);
					long tagLengths = ((length + chunkLength - 1) / chunkLength) * 16L + 16L;
					// data blocks + final tag
					pOut = new PgpEncryptedDataGenerator.ClosableBcpgOutputStream(@out, encOut, (length + tagLengths + 4L + ivOrSaltLen));
				}
				else {
					pOut = new PgpEncryptedDataGenerator.ClosableBcpgOutputStream(@out, encOut, buffer);
				}
				genOut = cOut = dataEncryptor.GetOutputStream(pOut);
			}
			else {
				if (digestCalc != null) {
					encOut = SymmetricEncIntegrityPacket.CreateVersion1Packet();
					if (useOldFormat) {
						throw new PgpException("symmetric-enc-integrity packets not supported in old PGP format");
					}
				}
				else {
					encOut = new SymmetricEncDataPacket();
				}
				if (buffer == null) {
					//
					// we have to add block size + 2 for the generated IV and + 1 + 22 if integrity protected
					//
					long outLength = (digestCalc == null) ? length + dataEncryptor.BlockSize + 2 : length + dataEncryptor.BlockSize + 2 + 1 + 22;
					pOut = new PgpEncryptedDataGenerator.ClosableBcpgOutputStream(@out, encOut, outLength, useOldFormat);
				}
				else {
					pOut = new PgpEncryptedDataGenerator.ClosableBcpgOutputStream(@out, encOut, buffer);
				}
				genOut = cOut = dataEncryptor.GetOutputStream(pOut);
				if (digestCalc != null) {
					genOut = new TeeOutputStream(digestCalc.OutputStream, cOut);
				}
				byte[] inLineIv = new byte[dataEncryptor.BlockSize + 2];
				rand.NextBytes(inLineIv);
				inLineIv[inLineIv.Length - 1] = inLineIv[inLineIv.Length - 3];
				inLineIv[inLineIv.Length - 2] = inLineIv[inLineIv.Length - 4];
				genOut.Write(inLineIv);
			}
			return new WrappedGeneratorStream(genOut, this);
		}
		catch (System.IO.IOException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception creating cipher", e);
		}
	}

	/// <summary>
	/// Create an OutputStream based on the configured methods to write a single encrypted object of
	/// known length.
	/// </summary>
	/// <param name="out">the stream to write encrypted packets to.</param>
	/// <param name="length">the length of the data to be encrypted.</param>
	/// <returns>the output stream to write data to for encryption.</returns>
	/// <exception cref="PgpException">
	/// if an error occurs initialising PGP encryption for the configured
	///                               encryption methods.
	/// </exception>
	/// <remarks>
	/// <para>
	/// The stream created can be closed off by either calling close() on the stream or close() on
	/// the generator. Closing the returned stream does not close off the OutputStream parameter out.</para><para>Throws <c>IOException</c> if an error occurs writing stream header information to the provider
	///                               output stream.</para><para>Throws <c>IllegalStateException</c> if this generator already has an open OutputStream, or no
	///                               <see cref="PgpEncryptedDataGenerator.AddMethod">encryption methods</see> are
	///                               configured.</para>
	/// </remarks>
	public virtual System.IO.Stream Open(System.IO.Stream @out, long length) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return this.Open(out_, length, null);
	}

	/// <summary>
	/// Create an OutputStream which will encrypt the data as it is written to it. The stream of
	/// encrypted data will be written out in chunks (partial packets) according to the size of the
	/// passed in buffer.
	/// </summary>
	/// <param name="out">the stream to write encrypted packets to.</param>
	/// <param name="buffer">
	/// a buffer to use to buffer and write partial packets. The returned stream takes
	///               ownership of the buffer and will use it to buffer plaintext data for encryption.
	/// </param>
	/// <returns>the output stream to write data to for encryption.</returns>
	/// <exception cref="PgpException">
	/// if an error occurs initialising PGP encryption for the configured
	///                               encryption methods.
	/// </exception>
	/// <remarks>
	/// <para>
	/// The stream created can be closed off by either calling close() on the stream or close() on
	/// the generator. Closing the returned stream does not close off the OutputStream parameter out.
	/// </para><para>
	/// Note: if the buffer is not a power of 2 in length only the largest power of 2 bytes
	/// worth of the buffer will be used.</para><para>Throws <c>IOException</c> if an error occurs writing stream header information to the provider
	///                               output stream.</para><para>Throws <c>IllegalStateException</c> if this generator already has an open OutputStream, or no
	///                               <see cref="PgpEncryptedDataGenerator.AddMethod">encryption methods</see> are
	///                               configured.</para>
	/// </remarks>
	public virtual System.IO.Stream Open(System.IO.Stream @out, byte[] buffer) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return this.Open(out_, 0, buffer);
	}

	/// <summary>
	/// Close off the encrypted object - this is equivalent to calling close on the stream returned
	/// by the <c>open()</c> methods.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Note: This does not close the underlying output stream, only the stream on top of it
	/// created by the <c>open()</c> method.</para><para>Throws <c>IOException</c> if an error occurs writing trailing information (such as integrity check
	///                     information) to the underlying stream.</para>
	/// </remarks>
	public virtual void Close() {
		if (cOut != null) {
			if (digestCalc != null) {
				//
				// hand code a mod detection packet
				//
				BcpgOutputStream bOut = new BcpgOutputStream(genOut, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.ModDetectionCode), 20);
				// For clarity; really only required if using partial body lengths
				bOut.Finish();
				bOut.Flush();
				byte[] dig = digestCalc.Digest;
				cOut.Write(dig);
			}
			cOut.Close();
			cOut = null;
			pOut = null;
		}
	}

	internal partial class ClosableBcpgOutputStream : BcpgOutputStream {
		public ClosableBcpgOutputStream(OutputStream @out, IBcpgHeaderObject header, byte[] buffer) : base(@out, (global::Org.BouncyCastle.Bcpg.PacketTag)(header.GetType()), buffer) {
			header.Encode(this);
		}

		public ClosableBcpgOutputStream(OutputStream @out, IBcpgHeaderObject header, long length, bool useOldIfPossible) : base(@out, (global::Org.BouncyCastle.Bcpg.PacketTag)(header.GetType()), length, useOldIfPossible) {
			header.Encode(this);
		}

		public ClosableBcpgOutputStream(OutputStream @out, IBcpgHeaderObject header, long length) : base(@out, (global::Org.BouncyCastle.Bcpg.PacketTag)(header.GetType()), length) {
			header.Encode(this);
		}

		public override void Close() {
			this.Finish();
		}
	}

	public partial interface ISessionKeyExtractionCallback {
		void ExtractSessionKey(PgpSessionKey sessionKey);
	}

	public sealed class ISessionKeyExtractionCallbackLambda(System.Action<PgpSessionKey> body) : ISessionKeyExtractionCallback {
		public void ExtractSessionKey(PgpSessionKey a0) {
			body(a0);
		}
	}
}
