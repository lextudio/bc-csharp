namespace Org.BouncyCastle.Crypto.Paddings;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultBufferedBlockCipher = Org.BouncyCastle.Crypto.DefaultBufferedBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

/// <summary>
/// A wrapper class that allows block ciphers to be used to process data in
/// a piecemeal fashion with padding. The PaddedBufferedBlockCipher
/// outputs a block only when the buffer is full and more data is being added,
/// or on a doFinal (unless the current block in the buffer is a pad block).
/// The default padding mechanism used is the one outlined in PKCS5/PKCS7.
/// </summary>
public partial class PaddedBufferedBlockCipher : DefaultBufferedBlockCipher {
	internal IBlockCipherPadding padding;

	/// <summary>Create a buffered block cipher with the desired padding.</summary>
	/// <param name="cipher">the underlying block cipher this buffering object wraps.</param>
	/// <param name="padding">the padding type.</param>
	public PaddedBufferedBlockCipher(IBlockCipher cipher, IBlockCipherPadding padding) {
		this.cipher = cipher;
		this.padding = padding;
		buf = new byte[cipher.GetBlockSize()];
		bufOff = 0;
	}

	/// <summary>Create a buffered block cipher PKCS7 padding</summary>
	/// <param name="cipher">the underlying block cipher this buffering object wraps.</param>
	public PaddedBufferedBlockCipher(IBlockCipher cipher) : this(cipher, new Pkcs7Padding()) {
	}

	/// <summary>initialise the cipher.</summary>
	/// <param name="forEncryption">
	/// if true the cipher is initialised for
	///  encryption, if false for decryption.
	/// </param>
	/// <param name="params">the key and other data required by the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public override void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		Reset();
		if (@params is ParametersWithRandom) {
			ParametersWithRandom p = (ParametersWithRandom)@params;
			padding.Init(p.Random);
			cipher.Init(forEncryption, p.Parameters);
		}
		else {
			padding.Init(null);
			cipher.Init(forEncryption, @params);
		}
	}

	/// <summary>
	/// return the minimum size of the output buffer required for an update
	/// plus a doFinal with an input of len bytes.
	/// </summary>
	/// <param name="len">the length of the input.</param>
	/// <returns>
	/// the space required to accommodate a call to update and doFinal
	/// with len bytes of input.
	/// </returns>
	public override int GetOutputSize(int len) {
		int total = len + bufOff;
		int leftOver = total % buf.Length;
		if (leftOver == 0) {
			if (forEncryption) {
				return total + buf.Length;
			}
			return total;
		}
		return total - leftOver + buf.Length;
	}

	/// <summary>
	/// return the size of the output buffer required for an update
	/// an input of len bytes.
	/// </summary>
	/// <param name="len">the length of the input.</param>
	/// <returns>
	/// the space required to accommodate a call to update
	/// with len bytes of input.
	/// </returns>
	public override int GetUpdateOutputSize(int len) {
		int total = len + bufOff;
		int leftOver = total % buf.Length;
		if (leftOver == 0) {
			return JavaMath.Max(0, total - buf.Length);
		}
		return total - leftOver;
	}

	/// <summary>process a single byte, producing an output block if neccessary.</summary>
	/// <param name="in">the input byte.</param>
	/// <param name="out">the space for any output that might be produced.</param>
	/// <param name="outOff">the offset from which the output will be copied.</param>
	/// <returns>the number of output bytes copied to out.</returns>
	/// <exception cref="DataLengthException">if there isn't enough space in out.</exception>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher isn't initialised.</remarks>
	public override int ProcessByte(byte @in, byte[] @out, int outOff) {
		int resultLen = 0;
		if (bufOff == buf.Length) {
			resultLen = cipher.ProcessBlock(buf, 0, @out, outOff);
			bufOff = 0;
		}
		buf[bufOff++] = @in;
		return resultLen;
	}

	/// <summary>process an array of bytes, producing output if necessary.</summary>
	/// <param name="in">the input byte array.</param>
	/// <param name="inOff">the offset at which the input data starts.</param>
	/// <param name="len">the number of bytes to be copied out of the input array.</param>
	/// <param name="out">the space for any output that might be produced.</param>
	/// <param name="outOff">the offset from which the output will be copied.</param>
	/// <returns>the number of output bytes copied to out.</returns>
	/// <exception cref="DataLengthException">if there isn't enough space in out.</exception>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher isn't initialised.</remarks>
	public override int ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		if (len < 0) {
			throw new System.ArgumentException("Can't have a negative input length!");
		}
		int blockSize = BlockSize;
		int length = GetUpdateOutputSize(len);
		if (length > 0) {
			if ((outOff + length) > @out.Length) {
				throw new OutputLengthException("output buffer too short");
			}
		}
		int resultLen = 0;
		int gapLen = buf.Length - bufOff;
		if (len > gapLen) {
			JavaSystem.Arraycopy(@in, inOff, buf, bufOff, gapLen);
			inOff += gapLen;
			len -= gapLen;
			if (@in == @out && Arrays.SegmentsOverlap(inOff, len, outOff, length)) {
				@in = new byte[len];
				JavaSystem.Arraycopy(@out, inOff, @in, 0, len);
				inOff = 0;
			}
			resultLen += cipher.ProcessBlock(buf, 0, @out, outOff);
			bufOff = 0;
			while (len > buf.Length) {
				resultLen += cipher.ProcessBlock(@in, inOff, @out, outOff + resultLen);
				len -= blockSize;
				inOff += blockSize;
			}
		}
		JavaSystem.Arraycopy(@in, inOff, buf, bufOff, len);
		bufOff += len;
		return resultLen;
	}

	/// <summary>
	/// Process the last block in the buffer. If the buffer is currently
	/// full and padding needs to be added a call to doFinal will produce
	/// 2 * getBlockSize() bytes.
	/// </summary>
	/// <param name="out">the array the block currently being held is copied into.</param>
	/// <param name="outOff">the offset at which the copying starts.</param>
	/// <returns>the number of output bytes copied to out.</returns>
	/// <exception cref="DataLengthException">
	/// if there is insufficient space in out for
	/// the output or we are decrypting and the input is not block size aligned.
	/// </exception>
	/// <exception cref="InvalidCipherTextException">if padding is expected and not found.</exception>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if the underlying cipher is not
	/// initialised.
	/// </remarks>
	public override int DoFinal(byte[] @out, int outOff) {
		int blockSize = cipher.GetBlockSize();
		int resultLen = 0;
		if (forEncryption) {
			if (bufOff == blockSize) {
				if ((outOff + 2 * blockSize) > @out.Length) {
					Reset();
					throw new OutputLengthException("output buffer too short");
				}
				resultLen = cipher.ProcessBlock(buf, 0, @out, outOff);
				bufOff = 0;
			}
			padding.AddPadding(buf, bufOff);
			resultLen += cipher.ProcessBlock(buf, 0, @out, outOff + resultLen);
			Reset();
		}
		else {
			if (bufOff == blockSize) {
				resultLen = cipher.ProcessBlock(buf, 0, buf, 0);
				bufOff = 0;
			}
			else {
				Reset();
				throw new DataLengthException("last block incomplete in decryption");
			}
			try {
				resultLen -= padding.PadCount(buf);
				JavaSystem.Arraycopy(buf, 0, @out, outOff, resultLen);
			}
			finally {
				Reset();
			}
		}
		return resultLen;
	}
}
