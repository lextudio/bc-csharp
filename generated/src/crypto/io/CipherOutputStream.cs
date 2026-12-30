namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;
using BufferedBlockCipher = Org.BouncyCastle.Crypto.BufferedBlockCipher;
using IAeadBlockCipher = Org.BouncyCastle.Crypto.Modes.IAeadBlockCipher;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;

/*
 * A CipherOutputStream is composed of an OutputStream and a cipher so that write() methods process
 * the written data with the cipher, and the output of the cipher is in turn written to the
 * underlying OutputStream. The cipher must be fully initialized before being used by a
 * CipherInputStream.
 * <p>
 * For example, if the cipher is initialized for encryption, the CipherOutputStream will encrypt the
 * data before writing the encrypted data to the underlying stream.
 */
public partial class CipherOutputStream : FilterOutputStream {
	private BufferedBlockCipher bufferedBlockCipher;

	private IStreamCipher streamCipher;

	private IAeadBlockCipher aeadBlockCipher;

	private readonly byte[] oneByte = new byte[1];

	private byte[] buf;

	private bool closed;

	/*
	 * Constructs a CipherOutputStream from an OutputStream and a
	 * BufferedBlockCipher.
	 */
	public CipherOutputStream(OutputStream os, BufferedBlockCipher cipher) : base(os) {
		this.bufferedBlockCipher = cipher;
	}

	/*
	 * Constructs a CipherOutputStream from an OutputStream and a
	 * BufferedBlockCipher.
	 */
	public CipherOutputStream(OutputStream os, IStreamCipher cipher) : base(os) {
		this.streamCipher = cipher;
	}

	/*
	 * Constructs a CipherOutputStream from an OutputStream and a AEADBlockCipher.
	 */
	public CipherOutputStream(OutputStream os, IAeadBlockCipher cipher) : base(os) {
		this.aeadBlockCipher = cipher;
	}

	/*
	 * Writes the specified byte to this output stream.
	 *
	 * @param b the <code>byte</code>.
	 * @throws java.io.IOException if an I/O error occurs.
	 */
	public override void Write(int b) {
		oneByte[0] = (byte)b;
		if (streamCipher != null) {
			@out.Write((sbyte)streamCipher.ReturnByte((byte)b));
		}
		else {
			Write(oneByte, 0, 1);
		}
	}

	/*
	 * Writes <code>b.length</code> bytes from the specified byte array
	 * to this output stream.
	 * <p>
	 * The <code>write</code> method of
	 * <code>CipherOutputStream</code> calls the <code>write</code>
	 * method of three arguments with the three arguments
	 * <code>b</code>, <code>0</code>, and <code>b.length</code>.
	 *
	 * @param b the data.
	 * @throws java.io.IOException if an I/O error occurs.
	 * @see #write(byte[], int, int)
	 */
	public override void Write(byte[] b) {
		Write(b, 0, b.Length);
	}

	/*
	 * Writes <code>len</code> bytes from the specified byte array
	 * starting at offset <code>off</code> to this output stream.
	 *
	 * @param b   the data.
	 * @param off the start offset in the data.
	 * @param len the number of bytes to write.
	 * @throws java.io.IOException if an I/O error occurs.
	 */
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

	/*
	 * Ensure the ciphertext buffer has space sufficient to accept an upcoming output.
	 *
	 * @param updateSize the size of the pending update.
	 * @param finalOutput <code>true</code> iff this the cipher is to be finalised.
	 */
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

	/*
	 * Flushes this output stream by forcing any buffered output bytes
	 * that have already been processed by the encapsulated cipher object
	 * to be written out.
	 * <p>
	 * Any bytes buffered by the encapsulated cipher
	 * and waiting to be processed by it will not be written out. For example,
	 * if the encapsulated cipher is a block cipher, and the total number of
	 * bytes written using one of the <code>write</code> methods is less than
	 * the cipher's block size, no bytes will be written out.
	 *
	 * @throws java.io.IOException if an I/O error occurs.
	 */
	public override void Flush() {
		@out.Flush();
	}

	/*
	 * Closes this output stream and releases any system resources
	 * associated with this stream.
	 * <p>
	 * This method invokes the <code>doFinal</code> method of the encapsulated
	 * cipher object, which causes any bytes buffered by the encapsulated
	 * cipher to be processed. The result is written out by calling the
	 * <code>flush</code> method of this output stream.
	 * <p>
	 * This method resets the encapsulated cipher object to its initial state
	 * and calls the <code>close</code> method of the underlying output
	 * stream.
	 * <p>
	 * Calling this method on a stream that is already closed has no effect.
	 *
	 * @throws java.io.IOException if an I/O error occurs.
	 * @throws InvalidCipherTextIOException if the data written to this stream was invalid ciphertext
	 * (e.g. the cipher is an AEAD cipher and the ciphertext tag check fails).
	 */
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
