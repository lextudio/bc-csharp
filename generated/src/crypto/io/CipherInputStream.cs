namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BufferedBlockCipher = Org.BouncyCastle.Crypto.BufferedBlockCipher;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAeadBlockCipher = Org.BouncyCastle.Crypto.Modes.IAeadBlockCipher;
using ISkippingCipher = Org.BouncyCastle.Crypto.ISkippingCipher;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;

/// <summary>
/// A CipherInputStream is composed of an InputStream and a cipher so that read() methods return data
/// that are read in from the underlying InputStream but have been additionally processed by the
/// Cipher. The cipher must be fully initialized before being used by a CipherInputStream.
/// </summary>
/// <remarks>
/// For example, if the Cipher is initialized for decryption, the
/// CipherInputStream will attempt to read in data and decrypt them,
/// before returning the decrypted data.
/// </remarks>
public partial class CipherInputStream : FilterInputStream {
	private const int INPUT_BUF_SIZE = 2048;

	private ISkippingCipher skippingCipher;

	private byte[] inBuf;

	private BufferedBlockCipher bufferedBlockCipher;

	private IStreamCipher streamCipher;

	private IAeadBlockCipher aeadBlockCipher;

	private byte[] buf;

	private byte[] markBuf;

	private int bufOff;

	private int maxBuf;

	private bool finalized;

	private System.Exception finalisationFailure;

	private bool closed;

	private long markPosition;

	private int markBufOff;

	private int markMaxBuf;

	private bool markFinalized;

	/// <summary>
	/// Constructs a CipherInputStream from an InputStream and a
	/// BufferedBlockCipher.
	/// </summary>
	public CipherInputStream(InputStream @is, BufferedBlockCipher cipher) : this(@is, cipher, INPUT_BUF_SIZE) {
	}

	/// <summary>Constructs a CipherInputStream from an InputStream and a StreamCipher.</summary>
	public CipherInputStream(InputStream @is, IStreamCipher cipher) : this(@is, cipher, INPUT_BUF_SIZE) {
	}

	/// <summary>Constructs a CipherInputStream from an InputStream and an AEADBlockCipher.</summary>
	public CipherInputStream(InputStream @is, IAeadBlockCipher cipher) : this(@is, cipher, INPUT_BUF_SIZE) {
	}

	/// <summary>
	/// Constructs a CipherInputStream from an InputStream, a
	/// BufferedBlockCipher, and a specified internal buffer size.
	/// </summary>
	public CipherInputStream(InputStream @is, BufferedBlockCipher cipher, int bufSize) : base(@is) {
		this.bufferedBlockCipher = cipher;
		this.inBuf = new byte[bufSize];
		this.skippingCipher = (cipher is ISkippingCipher) ? (ISkippingCipher)cipher : null;
	}

	/// <summary>
	/// Constructs a CipherInputStream from an InputStream, a StreamCipher, and a specified internal buffer size.
	/// </summary>
	public CipherInputStream(InputStream @is, IStreamCipher cipher, int bufSize) : base(@is) {
		this.streamCipher = cipher;
		this.inBuf = new byte[bufSize];
		this.skippingCipher = (cipher is ISkippingCipher) ? (ISkippingCipher)cipher : null;
	}

	/// <summary>
	/// Constructs a CipherInputStream from an InputStream, an AEADBlockCipher, and a specified internal buffer size.
	/// </summary>
	public CipherInputStream(InputStream @is, IAeadBlockCipher cipher, int bufSize) : base(@is) {
		this.aeadBlockCipher = cipher;
		this.inBuf = new byte[bufSize];
		this.skippingCipher = (cipher is ISkippingCipher) ? (ISkippingCipher)cipher : null;
	}

	/// <summary>
	/// Read data from underlying stream and process with cipher until end of stream or some data is
	/// available after cipher processing.
	/// </summary>
	/// <returns>-1 to indicate end of stream, or the number of bytes (&gt; 0) available.</returns>
	private int NextChunk() {
		if (finalized) {
			CheckFinalisation();
			return -1;
		}
		bufOff = 0;
		maxBuf = 0;
		// Keep reading until EOF or cipher processing produces data
		while (maxBuf == 0) {
			int read = @in.ReadInto(inBuf);
			if (read == -1) {
				FinaliseCipher();
				if (maxBuf == 0) {
					return -1;
				}
				return maxBuf;
			}
			try {
				EnsureCapacity(read, false);
				if (bufferedBlockCipher != null) {
					maxBuf = bufferedBlockCipher.ProcessBytes(inBuf, 0, read, buf, 0);
				}
				else if (aeadBlockCipher != null) {
					maxBuf = aeadBlockCipher.ProcessBytes(inBuf, 0, read, buf, 0);
				}
				else {
					streamCipher.ProcessBytes(inBuf, 0, read, buf, 0);
					maxBuf = read;
				}
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new CipherIOException("Error processing stream ", e);
			}
		}
		return maxBuf;
	}

	private void FinaliseCipher() {
		try {
			finalized = true;
			EnsureCapacity(0, true);
			if (bufferedBlockCipher != null) {
				maxBuf = bufferedBlockCipher.DoFinal(buf, 0);
			}
			else if (aeadBlockCipher != null) {
				maxBuf = aeadBlockCipher.DoFinal(buf, 0);
			}
			else {
				maxBuf = 0;
				// a stream cipher
			}
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			finalisationFailure = e;
			CheckFinalisation();
		}
	}

	// a new exception each time: try-with-resources cannot suppress an exception with itself
	private void CheckFinalisation() {
		if (finalisationFailure is InvalidCipherTextException) {
			throw new InvalidCipherTextIOException("Error finalising cipher", finalisationFailure);
		}
		if (finalisationFailure != null) {
			throw Exceptions.IoException("Error finalising cipher " + Strings.Of(finalisationFailure), finalisationFailure);
		}
	}

	/// <summary>
	/// Reads data from the underlying stream and processes it with the cipher until the cipher
	/// outputs data, and returns the next available byte.
	/// </summary>
	/// <exception cref="InvalidCipherTextIOException">
	/// if the data read from the stream was invalid ciphertext
	/// (e.g. the cipher is an AEAD cipher and the ciphertext tag check fails).
	/// </exception>
	/// <remarks>
	/// <para>
	/// If the underlying stream is exhausted by this call, the cipher will be finalised.
	/// </para><para>Throws <c>IOException</c> if there was an error closing the input stream.</para>
	/// </remarks>
	public override int Read() {
		if (bufOff >= maxBuf) {
			if (NextChunk() < 0) {
				return -1;
			}
		}
		return buf[bufOff++] & 0xff;
	}

	/// <summary>
	/// Reads data from the underlying stream and processes it with the cipher until the cipher
	/// outputs data, and then returns up to <c>b.length</c> bytes in the provided array.
	/// </summary>
	/// <param name="b">the buffer into which the data is read.</param>
	/// <returns>
	/// the total number of bytes read into the buffer, or <c>-1</c> if there is no
	///         more data because the end of the stream has been reached.
	/// </returns>
	/// <exception cref="InvalidCipherTextIOException">
	/// if the data read from the stream was invalid ciphertext
	/// (e.g. the cipher is an AEAD cipher and the ciphertext tag check fails).
	/// </exception>
	/// <remarks>
	/// <para>
	/// If the underlying stream is exhausted by this call, the cipher will be finalised.
	/// </para><para>Throws <c>IOException</c> if there was an error closing the input stream.</para>
	/// </remarks>
	public override int ReadInto(byte[] b) {
		return ReadInto(b, 0, b.Length);
	}

	/// <summary>
	/// Reads data from the underlying stream and processes it with the cipher until the cipher
	/// outputs data, and then returns up to <c>len</c> bytes in the provided array.
	/// </summary>
	/// <param name="b">the buffer into which the data is read.</param>
	/// <param name="off">the start offset in the destination array <c>b</c></param>
	/// <param name="len">the maximum number of bytes read.</param>
	/// <returns>
	/// the total number of bytes read into the buffer, or <c>-1</c> if there is no
	///         more data because the end of the stream has been reached.
	/// </returns>
	/// <exception cref="InvalidCipherTextIOException">
	/// if the data read from the stream was invalid ciphertext
	/// (e.g. the cipher is an AEAD cipher and the ciphertext tag check fails).
	/// </exception>
	/// <remarks>
	/// <para>
	/// If the underlying stream is exhausted by this call, the cipher will be finalised.
	/// </para><para>Throws <c>IOException</c> if there was an error closing the input stream.</para>
	/// </remarks>
	public override int ReadInto(byte[] b, int off, int len) {
		if (bufOff >= maxBuf) {
			if (NextChunk() < 0) {
				return -1;
			}
		}
		int toSupply = JavaMath.Min(len, Available());
		JavaSystem.Arraycopy(buf, bufOff, b, off, toSupply);
		bufOff += toSupply;
		return toSupply;
	}

	public override long Skip(long n) {
		if (n <= 0) {
			return 0;
		}
		if (skippingCipher != null) {
			int avail = Available();
			if (n <= avail) {
				bufOff += (int)n;
				return n;
			}
			bufOff = maxBuf;
			long skip = @in.Skip(n - avail);
			long cSkip = skippingCipher.Skip(skip);
			if (skip != cSkip) {
				throw new System.IO.IOException("Unable to skip cipher " + skip + " bytes.");
			}
			return skip + avail;
		}
		else {
			int skip = (int)JavaMath.Min(n, Available());
			bufOff += skip;
			return skip;
		}
	}

	public override int Available() {
		return maxBuf - bufOff;
	}

	/// <summary>Ensure the cipher text buffer has space sufficient to accept an upcoming output.</summary>
	/// <param name="updateSize">the size of the pending update.</param>
	/// <param name="finalOutput"><c>true</c> iff this the cipher is to be finalised.</param>
	private void EnsureCapacity(int updateSize, bool finalOutput) {
		int bufLen = updateSize;
		if (finalOutput) {
			if (bufferedBlockCipher != null) {
				bufLen = bufferedBlockCipher.GetOutputSize(updateSize);
			}
			else if (aeadBlockCipher != null) {
				bufLen = aeadBlockCipher.GetOutputSize(updateSize);
			}
		}
		else {
			if (bufferedBlockCipher != null) {
				bufLen = bufferedBlockCipher.GetUpdateOutputSize(updateSize);
			}
			else if (aeadBlockCipher != null) {
				bufLen = aeadBlockCipher.GetUpdateOutputSize(updateSize);
			}
		}
		if ((buf == null) || (buf.Length < bufLen)) {
			buf = new byte[bufLen];
		}
	}

	/// <summary>
	/// Closes the underlying input stream and finalises the processing of the data by the cipher.
	/// Closing a stream that is already closed only closes the underlying stream again.
	/// </summary>
	/// <exception cref="InvalidCipherTextIOException">
	/// if the data read from the stream was invalid ciphertext
	///             (e.g. the cipher is an AEAD cipher and the ciphertext tag check fails), including
	///             where an earlier read has already reported it.
	/// </exception>
	/// <remarks>Throws <c>IOException</c> if there was an error closing the input stream.</remarks>
	public override void Close() {
		try {
			@in.Close();
		}
		finally {
			bool firstClose = !closed;
			closed = true;
			try {
				// Errors in cipher finalisation trump I/O error closing input
				if (!finalized) {
					// Reset the cipher, discarding any data buffered in it
					FinaliseCipher();
				}
				else if (firstClose) {
					CheckFinalisation();
				}
			}
			finally {
				ClearBuffers();
			}
		}
	}

	private void ClearBuffers() {
		maxBuf = bufOff = 0;
		markBufOff = 0;
		markMaxBuf = 0;
		markFinalized = true;
		markPosition = 0;
		if (markBuf != null) {
			Arrays.Fill(markBuf, unchecked((byte)(0)));
			markBuf = null;
		}
		if (buf != null) {
			Arrays.Fill(buf, unchecked((byte)(0)));
			buf = null;
		}
		Arrays.Fill(inBuf, unchecked((byte)(0)));
	}

	/// <summary>Mark the current position.</summary>
	/// <param name="readlimit">the maximum read ahead required before a reset() may be called.</param>
	/// <remarks>
	/// This method only works if markSupported() returns true - which means the underlying stream supports marking, and the cipher passed
	/// in to this stream's constructor is a SkippingCipher (so capable of being reset to an arbitrary point easily).
	/// </remarks>
	public override void Mark(int readlimit) {
		// this stream reads up to a buffer ahead of its caller, so the underlying stream has to allow for that too
		@in.Mark((readlimit > Integer.MAX_VALUE - inBuf.Length) ? Integer.MAX_VALUE : readlimit + inBuf.Length);
		if (skippingCipher != null) {
			markPosition = skippingCipher.Position;
		}
		markBuf = Arrays.Clone(buf, markBuf);
		markBufOff = bufOff;
		markMaxBuf = maxBuf;
		markFinalized = finalized;
	}

	/// <summary>Reset to the last marked position, if supported.</summary>
	/// <remarks>
	/// Throws <c>IOException</c> if marking not supported by the cipher used, or the underlying stream.
	/// </remarks>
	public override void Reset() {
		if (skippingCipher == null) {
			throw new System.IO.IOException("cipher must implement SkippingCipher to be used with reset()");
		}
		@in.Reset();
		skippingCipher.SeekTo(markPosition);
		if (markBuf != null) {
			buf = Arrays.Clone(markBuf, buf);
		}
		bufOff = markBufOff;
		maxBuf = markMaxBuf;
		finalized = markFinalized;
		if (!finalized) {
			finalisationFailure = null;
		}
	}

	/// <summary>
	/// Return true if mark(readlimit) is supported. This will be true if the underlying stream supports marking and the
	/// cipher used is a SkippingCipher,
	/// </summary>
	/// <returns>true if mark(readlimit) supported, false otherwise.</returns>
	public override bool MarkSupported() {
		if (skippingCipher != null) {
			return @in.MarkSupported();
		}
		return false;
	}
}
