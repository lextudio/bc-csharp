namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using AeadUtilities = Org.BouncyCastle.Bcpg.AeadUtilities;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CamelliaEngine = Org.BouncyCastle.Crypto.Engines.CamelliaEngine;
using EaxBlockCipher = Org.BouncyCastle.Crypto.Modes.EaxBlockCipher;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using GcmBlockCipher = Org.BouncyCastle.Crypto.Modes.GcmBlockCipher;
using HkdfBytesGenerator = Org.BouncyCastle.Crypto.Generators.HkdfBytesGenerator;
using HkdfParameters = Org.BouncyCastle.Crypto.Parameters.HkdfParameters;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using IAeadBlockCipher = Org.BouncyCastle.Crypto.Modes.IAeadBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IPgpDataDecryptor = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataDecryptor;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OcbBlockCipher = Org.BouncyCastle.Crypto.Modes.OcbBlockCipher;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpSessionKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKey;
using PgpaeadUtil = Org.BouncyCastle.Bcpg.OpenPgp.PgpaeadUtil;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using SymmetricKeyUtilities = Org.BouncyCastle.Bcpg.SymmetricKeyUtilities;

public partial class BcAeadUtil : PgpaeadUtil {
	internal const string RecoverAEADEncryptedSessionDataErrorMessage = "Exception recovering session info";

	private const string ProcessAeadKeyDataErrorMessage = "Exception recovering AEAD protected private key material";

	internal const string GetEskAndTagErrorMessage = "cannot encrypt session info";

	/// <summary>
	/// Derive a message key and IV from the given session key.
	/// The result is two byte arrays containing the key bytes and the IV.
	/// </summary>
	/// <param name="aeadAlgo">AEAD algorithm</param>
	/// <param name="cipherAlgo">symmetric cipher algorithm</param>
	/// <param name="sessionKey">session key</param>
	/// <param name="salt">salt</param>
	/// <param name="hkdfInfo">HKDF info</param>
	/// <returns>message key and separate IV</returns>
	internal static byte[][] DeriveMessageKeyAndIv(int aeadAlgo, int cipherAlgo, byte[] sessionKey, byte[] salt, byte[] hkdfInfo) {
		int keyLen = SymmetricKeyUtilities.GetKeyLengthInOctets((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(cipherAlgo));
		int ivLen = AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgo));
		byte[] messageKeyAndIv = GenerateHKDFBytes(sessionKey, salt, hkdfInfo, keyLen + ivLen - 8);
		return new byte[][] { Arrays.CopyOfRange(messageKeyAndIv, 0, keyLen), Arrays.CopyOfRange(messageKeyAndIv, keyLen, keyLen + ivLen) };
	}

	internal static byte[] GenerateHKDFBytes(byte[] sessionKey, byte[] salt, byte[] hkdfInfo, int len) {
		HkdfParameters hkdfParameters = new HkdfParameters(sessionKey, salt, hkdfInfo);
		HkdfBytesGenerator hkdfGen = new HkdfBytesGenerator(new Sha256Digest());
		hkdfGen.Init(hkdfParameters);
		byte[] messageKeyAndIv = new byte[len];
		hkdfGen.GenerateBytes(messageKeyAndIv, 0, messageKeyAndIv.Length);
		return messageKeyAndIv;
	}

	internal sealed class IEngine_1 : BcAeadUtil.IEngine {
		internal IEngine_1() {
		}

		public IBlockCipher NewInstance() {
			return AesEngine.NewInstance();
		}
	}

	internal sealed class IEngine_2 : BcAeadUtil.IEngine {
		internal IEngine_2() {
		}

		public IBlockCipher NewInstance() {
			return new CamelliaEngine();
		}
	}

	public static IAeadBlockCipher CreateAEADCipher(int encAlgorithm, int aeadAlgorithm) {
		if (encAlgorithm == ISymmetricKeyAlgorithmTags.Aes128 || encAlgorithm == ISymmetricKeyAlgorithmTags.Aes192 || encAlgorithm == ISymmetricKeyAlgorithmTags.Aes256) {
			return CreateAEADCipher(aeadAlgorithm, new IEngine_1());
		}
		else if (encAlgorithm == ISymmetricKeyAlgorithmTags.Camellia128 || encAlgorithm == ISymmetricKeyAlgorithmTags.Camellia192 || encAlgorithm == ISymmetricKeyAlgorithmTags.Camellia256) {
			return CreateAEADCipher(aeadAlgorithm, new IEngine_2());
		}
		// Block Cipher must work on 16 byte blocks
		throw new PgpException("AEAD only supported for AES and Camellia based algorithms");
	}

	internal partial interface IEngine {
		IBlockCipher NewInstance();
	}

	internal sealed class IEngineLambda(System.Func<IBlockCipher> body) : IEngine {
		public IBlockCipher NewInstance() {
			return body();
		}
	}

	private static IAeadBlockCipher CreateAEADCipher(int aeadAlgorithm, BcAeadUtil.IEngine engine) {
		switch (aeadAlgorithm) {
		case IAeadAlgorithmTags.Eax:
			return new EaxBlockCipher(engine.NewInstance());
		case IAeadAlgorithmTags.Ocb:
			return new OcbBlockCipher(engine.NewInstance(), engine.NewInstance());
		case IAeadAlgorithmTags.Gcm:
			return GcmBlockCipher.NewInstance(engine.NewInstance());
		default:
			throw new PgpException("unrecognised AEAD algorithm: " + aeadAlgorithm);
		}
	}

	internal sealed class IPgpDataDecryptor_3 : IPgpDataDecryptor {
		internal IPgpDataDecryptor_3(IAeadBlockCipher val_c, KeyParameter val_secretKey, byte[] val_iv, int val_encAlgorithm, int val_aeadAlgorithm, int val_chunkSize, byte[] val_aaData) {
			this.val_c = val_c;
			this.val_secretKey = val_secretKey;
			this.val_iv = val_iv;
			this.val_encAlgorithm = val_encAlgorithm;
			this.val_aeadAlgorithm = val_aeadAlgorithm;
			this.val_chunkSize = val_chunkSize;
			this.val_aaData = val_aaData;
		}

		public InputStream GetInputStream(InputStream @in) {
			try {
				return new BcAeadUtil.PgpAeadInputStream(true, @in, val_c, val_secretKey, val_iv, val_encAlgorithm, val_aeadAlgorithm, val_chunkSize, val_aaData);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalStateException("unable to open stream: " + e.Message, e);
			}
		}

		public int BlockSize {
			get {
				return val_c.UnderlyingCipher.GetBlockSize();
			}
		}

		public IPgpDigestCalculator IntegrityCalculator {
			get {
				return new Sha1pgpDigestCalculator();
			}
		}

		internal readonly IAeadBlockCipher val_c;

		internal readonly KeyParameter val_secretKey;

		internal readonly byte[] val_iv;

		internal readonly int val_encAlgorithm;

		internal readonly int val_aeadAlgorithm;

		internal readonly int val_chunkSize;

		internal readonly byte[] val_aaData;
	}

	/// <summary>
	/// Create a decryptor for OpenPGP v5 AED (AEAD Encrypted Data) packets.
	/// This is type of packet is used by GnuPG.
	/// For version 2 SEIPD packets used in OpenPGP v6, see
	/// <c>createOpenPgpV6DataDecryptor(SymmetricEncIntegrityPacket, PGPSessionKey)</c> instead.
	/// </summary>
	/// <param name="aeadEncDataPacket">AEAD encrypted data packet</param>
	/// <param name="sessionKey">
	/// session key retrieved from a version 5 symmetric-key encrypted session key packet
	///                          or version 3 public-key encrypted session key packet.
	/// </param>
	/// <returns>decryptor for AEAD encrypted data packets</returns>
	/// <exception cref="PgpException"></exception>
	internal static IPgpDataDecryptor CreateOpenPgpV5DataDecryptor(AeadEncDataPacket aeadEncDataPacket, PgpSessionKey sessionKey) {
		int aeadAlgorithm = (sbyte)aeadEncDataPacket.AeadAlgorithm;
		byte[] iv = aeadEncDataPacket.IV;
		int chunkSize = aeadEncDataPacket.ChunkSize;
		int encAlgorithm = sessionKey.Algorithm;
		byte[] key = sessionKey.Key;
		byte[] aaData = aeadEncDataPacket.AAData;
		KeyParameter secretKey = new KeyParameter(key);
		IAeadBlockCipher c = CreateAEADCipher(encAlgorithm, aeadAlgorithm);
		return new IPgpDataDecryptor_3(c, secretKey, iv, encAlgorithm, aeadAlgorithm, chunkSize, aaData);
	}

	internal sealed class IPgpDataDecryptor_4 : IPgpDataDecryptor {
		internal IPgpDataDecryptor_4(IAeadBlockCipher val_c, KeyParameter val_secretKey, byte[] val_iv, int val_cipherAlgo, int val_aeadAlgo, int val_chunkSize, byte[] val_aaData) {
			this.val_c = val_c;
			this.val_secretKey = val_secretKey;
			this.val_iv = val_iv;
			this.val_cipherAlgo = val_cipherAlgo;
			this.val_aeadAlgo = val_aeadAlgo;
			this.val_chunkSize = val_chunkSize;
			this.val_aaData = val_aaData;
		}

		public InputStream GetInputStream(InputStream @in) {
			try {
				return new BcAeadUtil.PgpAeadInputStream(false, @in, val_c, val_secretKey, val_iv, val_cipherAlgo, val_aeadAlgo, val_chunkSize, val_aaData);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalStateException("unable to open stream: " + e.Message, e);
			}
		}

		public int BlockSize {
			get {
				return val_c.UnderlyingCipher.GetBlockSize();
			}
		}

		public IPgpDigestCalculator IntegrityCalculator {
			get {
				return new Sha1pgpDigestCalculator();
			}
		}

		internal readonly IAeadBlockCipher val_c;

		internal readonly KeyParameter val_secretKey;

		internal readonly byte[] val_iv;

		internal readonly int val_cipherAlgo;

		internal readonly int val_aeadAlgo;

		internal readonly int val_chunkSize;

		internal readonly byte[] val_aaData;
	}

	/// <summary>
	/// Create a data decryptor for SEIPD v2 packets used in OpenPGP v6.
	/// Those are symmetrically encrypted integrity protected data packets that make use of AEAD.
	/// </summary>
	/// <param name="seipd">version 2 symmetrically encrypted integrity-protected data packet</param>
	/// <param name="sessionKey">
	/// session key as retrieved from a version 6 symmetric- or public-key-encrypted session key packet.
	/// </param>
	/// <returns>decryptor</returns>
	/// <exception cref="PgpException"></exception>
	internal static IPgpDataDecryptor CreateOpenPgpV6DataDecryptor(SymmetricEncIntegrityPacket seipd, PgpSessionKey sessionKey) {
		// We cannot handle v1 SEIPD packets in this method (OpenPGP v4)
		if (seipd.Version == SymmetricEncIntegrityPacket.Version1) {
			throw new PgpException("SEIPD packet MUST be of version 2 or greater.");
		}
		int cipherAlgo = seipd.CipherAlgorithm;
		int aeadAlgo = seipd.AeadAlgorithm;
		int chunkSize = seipd.ChunkSize;
		byte[] aaData = seipd.GetAAData();
		byte[][] messageKeyAndIv = DeriveMessageKeyAndIv(aeadAlgo, cipherAlgo, sessionKey.Key, seipd.Salt, aaData);
		byte[] messageKey = messageKeyAndIv[0];
		byte[] iv = messageKeyAndIv[1];
		KeyParameter secretKey = new KeyParameter(messageKey);
		IAeadBlockCipher c = CreateAEADCipher(cipherAlgo, aeadAlgo);
		return new IPgpDataDecryptor_4(c, secretKey, iv, cipherAlgo, aeadAlgo, chunkSize, aaData);
	}

	internal static byte[] ProcessAEADData(bool forEncryption, int encAlgorithm, int aeadAlgorithm, byte[] key, byte[] iv, byte[] aad, byte[] msg, int off, int len, string errorMessage) {
		IAeadBlockCipher cipher = CreateAEADCipher(encAlgorithm, aeadAlgorithm);
		try {
			return ProcessAEADData(forEncryption, cipher, new KeyParameter(key), iv, aad, msg, off, len);
		}
		catch (InvalidCipherTextException e) {
			throw new PgpException(errorMessage, e);
		}
	}

	internal static byte[] ProcessAEADData(bool forEncryption, IAeadBlockCipher cipher, KeyParameter key, byte[] iv, byte[] aad, byte[] msg, int off, int msgLen) {
		cipher.Init(forEncryption, new AeadParameters(key, 128, iv, aad));
		int dataLen = cipher.GetOutputSize(msgLen);
		byte[] data = new byte[dataLen];
		dataLen = cipher.ProcessBytes(msg, off, msgLen, data, 0);
		cipher.DoFinal(data, dataLen);
		return data;
	}

	internal static byte[] ProcessAeadKeyData(bool forEncryption, int encAlgorithm, int aeadAlgorithm, byte[] s2kKey, byte[] iv, int packetTag, int keyVersion, byte[] keyData, int keyOff, int keyLen, byte[] pubkeyData) {
		byte[] key = GenerateHKDFBytes(s2kKey, null, new byte[] { (byte)(0xC0 | packetTag), (byte)keyVersion, (byte)encAlgorithm, (byte)aeadAlgorithm }, SymmetricKeyUtilities.GetKeyLengthInOctets((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm)));
		byte[] aad = Arrays.Prepend(pubkeyData, (byte)(0xC0 | packetTag));
		return ProcessAEADData(forEncryption, encAlgorithm, aeadAlgorithm, key, iv, aad, keyData, keyOff, keyLen, ProcessAeadKeyDataErrorMessage);
	}

	protected internal partial class PgpAeadInputStream : InputStream {
		internal readonly InputStream @in;

		internal readonly byte[] buf;

		internal readonly IAeadBlockCipher c;

		internal readonly KeyParameter secretKey;

		internal readonly byte[] aaData;

		internal readonly byte[] iv;

		internal readonly int chunkLength;

		internal readonly int tagLen;

		internal byte[] data;

		internal int dataOff;

		internal long chunkIndex = 0;

		internal long totalBytes = 0;

		internal bool aeadComplete = false;

		// set once the trailing message tag has been verified
		internal readonly bool isV5StyleAEAD;

		/// <summary>InputStream for decrypting AEAD encrypted data.</summary>
		/// <param name="isV5StyleAEAD">flavour of AEAD (OpenPGP v5 or v6)</param>
		/// <param name="in">underlying InputStream</param>
		/// <param name="c">decryption cipher</param>
		/// <param name="secretKey">decryption key</param>
		/// <param name="iv">initialization vector</param>
		/// <param name="encAlgorithm">symmetric cipher algorithm</param>
		/// <param name="aeadAlgorithm">AEAD algorithm</param>
		/// <param name="chunkSize">chunk size of the AEAD encryption</param>
		/// <param name="aaData">associated data</param>
		/// <remarks>Throws <c>IOException</c></remarks>
		public PgpAeadInputStream(bool isV5StyleAEAD, InputStream @in, IAeadBlockCipher c, KeyParameter secretKey, byte[] iv, int encAlgorithm, int aeadAlgorithm, int chunkSize, byte[] aaData) {
			this.isV5StyleAEAD = isV5StyleAEAD;
			this.@in = @in;
			this.iv = iv;
			this.chunkLength = (int)PgpaeadUtil.GetChunkLength(chunkSize);
			this.tagLen = AeadUtilities.GetAuthTagLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm));
			this.buf = new byte[chunkLength + tagLen + tagLen];
			// allow room for chunk tag and message tag
			this.c = c;
			this.secretKey = secretKey;
			this.aaData = aaData;
			// prime with 2 * tag len bytes.
			ReadAeadFully(buf, 0, tagLen + tagLen);
			// load the first block
			this.data = ReadBlock();
			this.dataOff = 0;
		}

		public override int Read() {
			if (data != null && dataOff == data.Length) {
				this.data = ReadBlock();
				this.dataOff = 0;
			}
			if (this.data == null) {
				return -1;
			}
			return data[dataOff++] & 0xff;
		}

		public override int ReadInto(byte[] b, int off, int len) {
			if (data != null && dataOff == data.Length) {
				this.data = ReadBlock();
				this.dataOff = 0;
			}
			if (this.data == null) {
				return -1;
			}
			int supplyLen = JavaMath.Min(len, Available());
			JavaSystem.Arraycopy(data, dataOff, b, off, supplyLen);
			dataOff += supplyLen;
			return supplyLen;
		}

		public override long Skip(long n) {
			if (n <= 0) {
				return 0;
			}
			int skip = (int)JavaMath.Min(n, Available());
			dataOff += skip;
			return skip;
		}

		public override int Available() {
			if (data != null && dataOff == data.Length) {
				this.data = ReadBlock();
				this.dataOff = 0;
			}
			if (this.data == null) {
				return -1;
			}
			return data.Length - dataOff;
		}

		internal byte[] ReadBlock() {
			// we initialise with the first 16 bytes as there is an additional 16 bytes following
			// the last chunk (which may not be the exact chunklength).
			int dataLen = ReadAeadFully(buf, tagLen + tagLen, chunkLength);
			if (dataLen == 0) {
				if (!aeadComplete) {
					// A chunk-aligned message (plaintext an exact multiple of chunkLength) ends after a
					// full-size final data chunk, so the trailing message tag was pre-read into the
					// look-ahead (buf[0..tagLen)) but the full-size-chunk path below never verified it.
					// Verify it now, before signalling EOF, so that truncation at a chunk boundary
					// (dropping trailing chunks plus the final tag) is rejected rather than accepted as
					// authentic - RFC 9580 5.13.2 relies on the final tag to authenticate the total length.
					VerifyFinalTag();
					aeadComplete = true;
				}
				return null;
			}
			byte[] adata = new byte[isV5StyleAEAD ? 13 : aaData.Length];
			JavaSystem.Arraycopy(aaData, 0, adata, 0, aaData.Length);
			if (isV5StyleAEAD) {
				PgpaeadUtil.XorChunkId(adata, chunkIndex);
			}
			byte[] decData;
			try {
				decData = BcAeadUtil.ProcessAEADData(false, c, secretKey, PgpaeadUtil.GetNonce(iv, chunkIndex), adata, buf, 0, dataLen + tagLen);
			}
			catch (InvalidCipherTextException e) {
				throw Exceptions.IoException("exception processing chunk " + chunkIndex + ": " + e.Message, e);
			}
			totalBytes += decData.Length;
			chunkIndex++;
			JavaSystem.Arraycopy(buf, dataLen + tagLen, buf, 0, tagLen);
			// copy back the "tag"
			if (dataLen != chunkLength) {
				VerifyFinalTag();
				aeadComplete = true;
			}
			else {
				ReadAeadFully(buf, tagLen, tagLen);
				// read the next tag bytes
			}
			return decData;
		}

		// truncation must not escape as an EOFException - nextPacketTag() reads one as a clean end of message
		internal int ReadAeadFully(byte[] b, int off, int len) {
			try {
				return Streams.ReadFully(@in, b, off, len);
			}
			catch (System.IO.EndOfStreamException e) {
				throw Exceptions.IoException("truncated AEAD data: " + e.Message, e);
			}
		}

		// Verify the trailing message tag, which is held in buf[0..tagLen). Called both for a short
		// final data chunk and for a chunk-aligned message whose final tag would otherwise be skipped.
		internal void VerifyFinalTag() {
			byte[] adata = GetAdata(isV5StyleAEAD, aaData, chunkIndex, totalBytes);
			try {
				c.Init(false, new AeadParameters(secretKey, 128, PgpaeadUtil.GetNonce(iv, chunkIndex), adata));
				// always full tag.
				if (isV5StyleAEAD) {
					c.ProcessAadBytes(Pack.LongToBigEndian(totalBytes), 0, 8);
				}
				c.ProcessBytes(buf, 0, tagLen, buf, 0);
				c.DoFinal(buf, 0);
				// check final tag
			}
			catch (InvalidCipherTextException e) {
				throw Exceptions.IoException("exception processing final tag: " + e.Message, e);
			}
		}

		internal static byte[] GetAdata(bool isV5StyleAEAD, byte[] aaData, long chunkIndex, long totalBytes) {
			byte[] adata;
			if (isV5StyleAEAD) {
				adata = new byte[13];
				JavaSystem.Arraycopy(aaData, 0, adata, 0, aaData.Length);
				PgpaeadUtil.XorChunkId(adata, chunkIndex);
			}
			else {
				adata = new byte[aaData.Length + 8];
				JavaSystem.Arraycopy(aaData, 0, adata, 0, aaData.Length);
				JavaSystem.Arraycopy(Pack.LongToBigEndian(totalBytes), 0, adata, aaData.Length, 8);
			}
			return adata;
		}
	}

	protected internal partial class PgpAeadOutputStream : OutputStream {
		internal readonly bool isV5StyleAEAD;

		internal readonly OutputStream @out;

		internal readonly byte[] data;

		internal readonly IAeadBlockCipher c;

		internal readonly KeyParameter secretKey;

		internal readonly byte[] aaData;

		internal readonly byte[] iv;

		internal readonly int chunkLength;

		internal readonly int tagLen;

		internal int dataOff;

		internal long chunkIndex = 0;

		internal long totalBytes = 0;

		/// <summary>OutputStream for AEAD encryption.</summary>
		/// <param name="isV5StyleAEAD">flavour of AEAD (OpenPGP v5 or v6)</param>
		/// <param name="out">underlying OutputStream</param>
		/// <param name="c">AEAD cipher</param>
		/// <param name="secretKey">secret key</param>
		/// <param name="iv">initialization vector</param>
		/// <param name="encAlgorithm">encryption algorithm</param>
		/// <param name="aeadAlgorithm">aead algorithm</param>
		/// <param name="chunkSize">chunk size of the AEAD encryption</param>
		public PgpAeadOutputStream(bool isV5StyleAEAD, OutputStream @out, IAeadBlockCipher c, KeyParameter secretKey, byte[] iv, int encAlgorithm, int aeadAlgorithm, int chunkSize) {
			this.isV5StyleAEAD = isV5StyleAEAD;
			this.@out = @out;
			this.iv = iv;
			this.chunkLength = (int)PgpaeadUtil.GetChunkLength(chunkSize);
			this.tagLen = AeadUtilities.GetAuthTagLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm));
			this.data = new byte[chunkLength];
			this.c = c;
			this.secretKey = secretKey;
			aaData = CreateAAD(isV5StyleAEAD, encAlgorithm, aeadAlgorithm, chunkSize);
		}

		internal byte[] CreateAAD(bool isV5StyleAEAD, int encAlgorithm, int aeadAlgorithm, int chunkSize) {
			if (isV5StyleAEAD) {
				return AeadEncDataPacket.CreateAAData(AeadEncDataPacket.Version1, encAlgorithm, aeadAlgorithm, chunkSize);
			}
			else {
				return SymmetricEncIntegrityPacket.CreateAAData(SymmetricEncIntegrityPacket.Version2, encAlgorithm, aeadAlgorithm, chunkSize);
			}
		}

		public override void Write(int b) {
			if (dataOff == data.Length) {
				WriteBlock();
			}
			data[dataOff++] = (byte)b;
		}

		public override void Write(byte[] b, int off, int len) {
			if (dataOff == data.Length) {
				WriteBlock();
			}
			if (len < data.Length - dataOff) {
				JavaSystem.Arraycopy(b, off, data, dataOff, len);
				dataOff += len;
			}
			else {
				int gap = data.Length - dataOff;
				JavaSystem.Arraycopy(b, off, data, dataOff, gap);
				dataOff += gap;
				WriteBlock();
				len -= gap;
				off += gap;
				while (len >= data.Length) {
					JavaSystem.Arraycopy(b, off, data, 0, data.Length);
					dataOff = data.Length;
					WriteBlock();
					len -= data.Length;
					off += data.Length;
				}
				if (len > 0) {
					JavaSystem.Arraycopy(b, off, data, 0, len);
					dataOff = len;
				}
			}
		}

		public override void Close() {
			Finish();
		}

		internal void WriteBlock() {
			bool v5StyleAEAD = isV5StyleAEAD;
			byte[] adata = v5StyleAEAD ? new byte[13] : new byte[aaData.Length];
			JavaSystem.Arraycopy(aaData, 0, adata, 0, aaData.Length);
			if (v5StyleAEAD) {
				PgpaeadUtil.XorChunkId(adata, chunkIndex);
			}
			try {
				c.Init(true, new AeadParameters(secretKey, 128, PgpaeadUtil.GetNonce(iv, chunkIndex), adata));
				// always full tag.
				// Do not encrypt in-place into the chunk-sized 'data' buffer: getOutputSize() accounts
				// for any bytes the cipher buffers internally plus the MAC, and the AEADBlockCipher
				// contract lets an implementation buffer differently from the pure-Java engines, so
				// doFinal can need more room than 'data' has.
				byte[] encData = new byte[c.GetOutputSize(dataOff)];
				int len = c.ProcessBytes(data, 0, dataOff, encData, 0);
				len += c.DoFinal(encData, len);
				@out.Write(encData, 0, len);
			}
			catch (InvalidCipherTextException e) {
				throw Exceptions.IoException("exception processing chunk " + chunkIndex + ": " + e.Message, e);
			}
			totalBytes += dataOff;
			chunkIndex++;
			dataOff = 0;
		}

		internal void Finish() {
			if (dataOff > 0) {
				WriteBlock();
			}
			bool v5StyleAEAD = isV5StyleAEAD;
			byte[] adata = BcAeadUtil.PgpAeadInputStream.GetAdata(v5StyleAEAD, aaData, chunkIndex, totalBytes);
			try {
				c.Init(true, new AeadParameters(secretKey, 128, PgpaeadUtil.GetNonce(iv, chunkIndex), adata));
				// always full tag.
				if (v5StyleAEAD) {
					c.ProcessAadBytes(Pack.LongToBigEndian(totalBytes), 0, 8);
				}
				c.DoFinal(data, 0);
				@out.Write(data, 0, tagLen);
				// output final tag
			}
			catch (InvalidCipherTextException e) {
				throw new System.IO.IOException("exception processing final tag: " + e.Message);
			}
			@out.Close();
		}
	}
}
