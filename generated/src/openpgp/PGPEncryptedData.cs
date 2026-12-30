namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using TeeInputStream = Org.BouncyCastle.Utilities.IO.TeeInputStream;

/*
 * A PGP encrypted data object.
 * <p>
 * Encrypted data packets are decrypted using a {@link PGPDataDecryptor} obtained from a
 * {@link PGPDataDecryptorFactory}.
 * </p>
 */
public abstract partial class PgpEncryptedData : ISymmetricKeyAlgorithmTags, IAeadAlgorithmTags {
	protected internal partial class TruncatedStream : InputStream {
		internal int[] m_lookAhead = new int[22];

		internal int bufPtr;

		internal InputStream @in;

		internal byte[] readBuffer = new byte[8192];

		internal TruncatedStream(System.IO.Stream @in) {
			InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
			for (int i = 0; i != m_lookAhead.Length; i++) {
				if ((m_lookAhead[i] = in_.Read()) < 0) {
					throw new System.IO.EndOfStreamException();
				}
			}
			bufPtr = 0;
			this.@in = in_;
		}

		public override int Read() {
			int ch = @in.Read();
			if (ch >= 0) {
				int c = m_lookAhead[bufPtr];
				m_lookAhead[bufPtr] = ch;
				bufPtr = (bufPtr + 1) % m_lookAhead.Length;
				return c;
			}
			return -1;
		}

		public override int ReadInto(byte[] b) {
			return ReadInto(b, 0, b.Length);
		}

		public override int ReadInto(byte[] b, int off, int len) {
			// Efficient index check copied from BufferedInputStream
			if ((off | len | off + len | b.Length - (off + len)) < 0) {
				throw new System.IndexOutOfRangeException();
			}
			else if (len == 0) {
				return 0;
			}
			// read into our buffer
			int maxRead = JavaMath.Min(readBuffer.Length, len);
			int bytesRead = @in.ReadInto(readBuffer, 0, maxRead);
			if (bytesRead < 0) {
				return -1;
			}
			// Copy lookahead to output
			int bytesFromLookahead = JavaMath.Min(bytesRead, m_lookAhead.Length);
			for (int i = 0; i < bytesFromLookahead; i++) {
				b[off + i] = (byte)m_lookAhead[(bufPtr + i) % m_lookAhead.Length];
			}
			// write tail of readBuffer to lookahead
			int bufferTail = bytesRead - bytesFromLookahead;
			for (int i = bufferTail; i < bytesRead; i++) {
				m_lookAhead[bufPtr] = readBuffer[i] & 0xff;
				// we're not at end of file.
				bufPtr = (bufPtr + 1) % m_lookAhead.Length;
			}
			// Copy head of readBuffer to output
			if (bufferTail != 0) {
				JavaSystem.Arraycopy(readBuffer, 0, b, off + bytesFromLookahead, bufferTail);
			}
			return bytesRead;
		}

		internal virtual int[] GetLookAhead() {
			int[] tmp = new int[m_lookAhead.Length];
			int count = 0;
			for (int i = bufPtr; i != m_lookAhead.Length; i++) {
				tmp[count++] = m_lookAhead[i];
			}
			for (int i = 0; i != bufPtr; i++) {
				tmp[count++] = m_lookAhead[i];
			}
			return tmp;
		}
	}

	internal InputStreamPacket encData;

	internal InputStream encStream;

	internal PgpEncryptedData.TruncatedStream truncStream;

	internal IPgpDigestCalculator integrityCalculator;

	internal PgpEncryptedData(InputStreamPacket encData) {
		this.encData = encData;
	}

	/*
	 * Return the raw input stream for the data stream.
	 * <p>
	 * Note this stream is shared with all other encryption methods in the same
	 * {@link PGPEncryptedDataList} and with any decryption methods in sub-classes, so consuming
	 * this stream will affect decryption.
	 * </p>
	 *
	 * @return the encrypted data in this packet.
	 */
	public virtual System.IO.Stream GetInputStream() {
		return encData.GetInputStream();
	}

	/*
	 * Checks whether the packet is integrity protected using a modification detection code package.
	 *
	 * @return <code>true</code> if there is a modification detection code package associated with
	 * this stream
	 */
	public virtual bool IsIntegrityProtected() {
		return (encData is SymmetricEncIntegrityPacket);
	}

	public virtual InputStreamPacket GetEncData() {
		return encData;
	}

	/*
	 * Checks whether the packet is protected using an AEAD algorithm.
	 *
	 * @return <code>true</code> if there is a modification detection code package associated with
	 * this stream
	 */
	public virtual bool IsAEAD() {
		if (encData is AeadEncDataPacket) {
			return true;
		}
		if (encData is SymmetricEncIntegrityPacket) {
			return ((SymmetricEncIntegrityPacket)encData).Version == SymmetricEncIntegrityPacket.Version2;
		}
		else {
			return false;
		}
	}

	/*
	 * Verifies the integrity of the packet against the modification detection code associated with
	 * it in the stream.
	 * <p>
	 * Note: This can only be called after the message has been read.
	 * </p>
	 *
	 * @return <code>true</code> if the message verifies, <code>false</code> otherwise.
	 * @throws PGPException if the message is not {@link #isIntegrityProtected() integrity
	 *                      protected}.
	 */
	public virtual bool Verify() {
		if (!this.IsIntegrityProtected()) {
			throw new PgpException("data not integrity protected.");
		}
		//
		// make sure we are at the end.
		//
		while (encStream.Read() >= 0) {
			// do nothing
		}
		if (IsAEAD()) {
			// AEAD data needs no manual verification, as decryption detects errors automatically
			return true;
		}
		//
		// process the MDC packet
		//
		int[] lookAhead = truncStream.GetLookAhead();
		OutputStream dOut = integrityCalculator.GetOutputStream();
		dOut.Write((sbyte)((byte)lookAhead[0]));
		dOut.Write((sbyte)((byte)lookAhead[1]));
		byte[] digest = integrityCalculator.GetDigest();
		byte[] streamDigest = new byte[digest.Length];
		for (int i = 0; i != streamDigest.Length; i++) {
			streamDigest[i] = (byte)lookAhead[i + 2];
		}
		return Arrays.ConstantTimeAreEqual(digest, streamDigest);
	}

	/*
	 * Return the version number of the Encrypted Session Key Packet.
	 *
	 * @return version
	 */
	public virtual int Version {
		get {
			throw new System.NotSupportedException("not supported - override required");
		}
	}

	/*
	 * Return the symmetric encryption algorithm that is used by the packet.
	 *
	 * @return algorithm
	 */
	public virtual global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag Algorithm {
		get {
			throw new System.NotSupportedException("not supported - override required");
		}
	}

	internal virtual bool ProcessSymmetricEncIntegrityPacketDataStream(bool withIntegrityPacket, IPgpDataDecryptor dataDecryptor, InputStream encIn, bool performQuickCheck) {
		encStream = dataDecryptor.GetInputStream(encIn);
		if (withIntegrityPacket) {
			truncStream = new PgpEncryptedData.TruncatedStream(encStream);
			integrityCalculator = dataDecryptor.GetIntegrityCalculator();
			encStream = new TeeInputStream(truncStream, integrityCalculator.GetOutputStream());
		}
		byte[] iv = new byte[dataDecryptor.GetBlockSize()];
		for (int i = 0; i != iv.Length; i++) {
			int ch = encStream.Read();
			if (ch < 0) {
				throw new System.IO.EndOfStreamException("unexpected end of stream.");
			}
			iv[i] = (byte)ch;
		}
		int v1 = encStream.Read();
		int v2 = encStream.Read();
		if (v1 < 0 || v2 < 0) {
			throw new System.IO.EndOfStreamException("unexpected end of stream.");
		}
		// The check bytes are consumed either way; signalling a mismatch is what makes the CFB quick check the Mister-Zuccherato oracle, so it is done only where PGPSymmetricKeyEncryptedData.useQuickCheck() allows it. For SEIPD v1 the MDC is the integrity check.
		if (!performQuickCheck) {
			return false;
		}
		bool repeatCheckPassed = iv[iv.Length - 2] == (byte)v1 && iv[iv.Length - 1] == (byte)v2;
		// Note: some versions of PGP appear to produce 0 for the extra
		// bytes rather than repeating the two previous bytes
		bool zeroesCheckPassed = v1 == 0 && v2 == 0;
		return !repeatCheckPassed && !zeroesCheckPassed;
	}
}
