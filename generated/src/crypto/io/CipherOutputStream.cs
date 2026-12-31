namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;
using BufferedBlockCipher = Org.BouncyCastle.Crypto.BufferedBlockCipher;
using IAeadBlockCipher = Org.BouncyCastle.Crypto.Modes.IAeadBlockCipher;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;

/// <summary>
/// A CipherOutputStream is composed of an OutputStream and a cipher so that write() methods process
/// the written data with the cipher, and the output of the cipher is in turn written to the
/// underlying OutputStream. The cipher must be fully initialized before being used by a
/// CipherInputStream.
/// </summary>
/// <remarks>
/// For example, if the cipher is initialized for encryption, the CipherOutputStream will encrypt the
/// data before writing the encrypted data to the underlying stream.
/// </remarks>
public partial class CipherOutputStream : FilterOutputStream {
	private BufferedBlockCipher bufferedBlockCipher;

	private IStreamCipher streamCipher;

	private IAeadBlockCipher aeadBlockCipher;

	private readonly byte[] oneByte = new byte[1];

	private byte[] buf;

	private bool closed;

	/// <summary>
	/// Constructs a CipherOutputStream from an OutputStream and a
	/// BufferedBlockCipher.
	/// </summary>
	public CipherOutputStream(OutputStream os, BufferedBlockCipher cipher) : base(os) {
		this.bufferedBlockCipher = cipher;
	}

	/// <summary>
	/// Constructs a CipherOutputStream from an OutputStream and a
	/// BufferedBlockCipher.
	/// </summary>
	public CipherOutputStream(OutputStream os, IStreamCipher cipher) : base(os) {
		this.streamCipher = cipher;
	}

	/// <summary>Constructs a CipherOutputStream from an OutputStream and a AEADBlockCipher.</summary>
	public CipherOutputStream(OutputStream os, IAeadBlockCipher cipher) : base(os) {
		this.aeadBlockCipher = cipher;
	}

	/// <summary>Writes the specified byte to this output stream.</summary>
	/// <param name="b">the <c>byte</c>.</param>
	/// <remarks>Throws <c>java.io.IOException</c> if an I/O error occurs.</remarks>
	public override void Write(int b) {
		oneByte[0] = (byte)b;
		if (streamCipher != null) {
			@out.Write((sbyte)streamCipher.ReturnByte((byte)b));
		}
		else {
			Write(oneByte, 0, 1);
		}
	}

	/// <summary>
	/// Writes <c>b.length</c> bytes from the specified byte array
	/// to this output stream.
	/// </summary>
	/// <param name="b">the data.</param>
	/// <seealso cref="CipherOutputStream.Write"/>
	/// <remarks>
	/// <para>
	/// The <c>write</c> method of
	/// <c>CipherOutputStream</c> calls the <c>write</c>
	/// method of three arguments with the three arguments
	/// <c>b</c>, <c>0</c>, and <c>b.length</c>.</para><para>Throws <c>java.io.IOException</c> if an I/O error occurs.</para>
	/// </remarks>
	public override void Write(byte[] b) {
		Write(b, 0, b.Length);
	}

	/// <summary>
	/// Writes <c>len</c> bytes from the specified byte array
	/// starting at offset <c>off</c> to this output stream.
	/// </summary>
	/// <param name="b">the data.</param>
	/// <param name="off">the start offset in the data.</param>
	/// <param name="len">the number of bytes to write.</param>
	/// <remarks>Throws <c>java.io.IOException</c> if an I/O error occurs.</remarks>
	public override void Write(byte[] b, int off, int len) {
		EnsureCapacity(len, false);
		if (bufferedBlockCipher != null) {
			int outLen = bufferedBlockCipher.ProcessBytes(b, off, len, buf, 0);
			if (outLen != 0) {
				@out.Write(buf, 0, outLen);
			}
		}
		else if (aeadBlockCipher != null) {
			int outLen = aeadBlockCipher.ProcessBytes(b, off, len, buf, 0);
			if (outLen != 0) {
				@out.Write(buf, 0, outLen);
			}
		}
		else {
			streamCipher.ProcessBytes(b, off, len, buf, 0);
			@out.Write(buf, 0, len);
		}
	}

	/// <summary>Ensure the ciphertext buffer has space sufficient to accept an upcoming output.</summary>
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
	/// Flushes this output stream by forcing any buffered output bytes
	/// that have already been processed by the encapsulated cipher object
	/// to be written out.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Any bytes buffered by the encapsulated cipher
	/// and waiting to be processed by it will not be written out. For example,
	/// if the encapsulated cipher is a block cipher, and the total number of
	/// bytes written using one of the <c>write</c> methods is less than
	/// the cipher's block size, no bytes will be written out.</para><para>Throws <c>java.io.IOException</c> if an I/O error occurs.</para>
	/// </remarks>
	public override void Flush() {
		@out.Flush();
	}

	/// <summary>
	/// Closes this output stream and releases any system resources
	/// associated with this stream.
	/// </summary>
	/// <exception cref="InvalidCipherTextIOException">
	/// if the data written to this stream was invalid ciphertext
	/// (e.g. the cipher is an AEAD cipher and the ciphertext tag check fails).
	/// </exception>
	/// <remarks>
	/// <para>
	/// This method invokes the <c>doFinal</c> method of the encapsulated
	/// cipher object, which causes any bytes buffered by the encapsulated
	/// cipher to be processed. The result is written out by calling the
	/// <c>flush</c> method of this output stream.
	/// </para><para>
	/// This method resets the encapsulated cipher object to its initial state
	/// and calls the <c>close</c> method of the underlying output
	/// stream.
	/// </para><para>
	/// Calling this method on a stream that is already closed has no effect.</para><para>Throws <c>java.io.IOException</c> if an I/O error occurs.</para>
	/// </remarks>
	public override void Close() {
		if (closed) {
			return;
		}
		closed = true;
		EnsureCapacity(0, true);
		System.IO.IOException error = null;
		try {
			if (bufferedBlockCipher != null) {
				int outLen = bufferedBlockCipher.DoFinal(buf, 0);
				if (outLen != 0) {
					@out.Write(buf, 0, outLen);
				}
			}
			else if (aeadBlockCipher != null) {
				int outLen = aeadBlockCipher.DoFinal(buf, 0);
				if (outLen != 0) {
					@out.Write(buf, 0, outLen);
				}
			}
			else if (streamCipher != null) {
				streamCipher.Reset();
			}
		}
		catch (InvalidCipherTextException e) {
			error = new InvalidCipherTextIOException("Error finalising cipher data", e);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			error = new CipherIOException("Error closing stream: ", e);
		}
		try {
			Flush();
			@out.Close();
		}
		catch (System.IO.IOException e) {
			// Invalid ciphertext takes precedence over close error
			if (error == null) {
				error = e;
			}
		}
		if (error != null) {
			throw error;
		}
	}
}
