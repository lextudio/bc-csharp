namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultBufferedBlockCipher = Org.BouncyCastle.Crypto.DefaultBufferedBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/// <summary>
/// A Cipher Text Stealing (CTS) mode cipher. CTS allows block ciphers to
/// be used to produce cipher text which is the same length as the plain text.
/// </summary>
public partial class CtsBlockCipher : DefaultBufferedBlockCipher {
	private int blockSize;

	/// <summary>Create a buffered block cipher that uses Cipher Text Stealing</summary>
	/// <param name="cipher">the underlying block cipher this buffering object wraps.</param>
	public CtsBlockCipher(IBlockCipher cipher) {
		if (cipher is StreamBlockCipher) {
			throw new System.ArgumentException("CTSBlockCipher can only accept ECB, or CBC ciphers");
		}
		this.cipher = cipher;
		blockSize = cipher.GetBlockSize();
		buf = new byte[blockSize * 2];
		bufOff = 0;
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
			return total - buf.Length;
		}
		return total - leftOver;
	}

	/// <summary>
	/// return the size of the output buffer required for an update plus a
	/// doFinal with an input of len bytes.
	/// </summary>
	/// <param name="len">the length of the input.</param>
	/// <returns>
	/// the space required to accommodate a call to update and doFinal
	/// with len bytes of input.
	/// </returns>
	public override int GetOutputSize(int len) {
		return len + bufOff;
	}

	/// <summary>process a single byte, producing an output block if necessary.</summary>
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
			JavaSystem.Arraycopy(buf, blockSize, buf, 0, blockSize);
			bufOff = blockSize;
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
			JavaSystem.Arraycopy(buf, blockSize, buf, 0, blockSize);
			bufOff = blockSize;
			while (len > blockSize) {
				JavaSystem.Arraycopy(@in, inOff, buf, bufOff, blockSize);
				resultLen += cipher.ProcessBlock(buf, 0, @out, outOff + resultLen);
				JavaSystem.Arraycopy(buf, blockSize, buf, 0, blockSize);
				len -= blockSize;
				inOff += blockSize;
			}
		}
		JavaSystem.Arraycopy(@in, inOff, buf, bufOff, len);
		bufOff += len;
		return resultLen;
	}

	/// <summary>Process the last block in the buffer.</summary>
	/// <param name="out">the array the block currently being held is copied into.</param>
	/// <param name="outOff">the offset at which the copying starts.</param>
	/// <returns>the number of output bytes copied to out.</returns>
	/// <exception cref="DataLengthException">
	/// if there is insufficient space in out for
	/// the output.
	/// </exception>
	/// <exception cref="InvalidCipherTextException">
	/// if cipher text decrypts wrongly (in
	/// case the exception will never get thrown).
	/// </exception>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if the underlying cipher is not
	/// initialised.
	/// </remarks>
	public override int DoFinal(byte[] @out, int outOff) {
		if (bufOff + outOff > @out.Length) {
			throw new OutputLengthException("output buffer to small in doFinal");
		}
		int blockSize = cipher.GetBlockSize();
		int len = bufOff - blockSize;
		byte[] block = new byte[blockSize];
		if (forEncryption) {
			if (bufOff < blockSize) {
				throw new DataLengthException("need at least one block of input for CTS");
			}
			cipher.ProcessBlock(buf, 0, block, 0);
			if (bufOff > blockSize) {
				for (int i = bufOff; i != buf.Length; i++) {
					buf[i] = block[i - blockSize];
				}
				for (int i = blockSize; i != bufOff; i++) {
					buf[i] ^= block[i - blockSize];
				}
				if (cipher is ICbcModeCipher) {
					IBlockCipher c = ((ICbcModeCipher)cipher).UnderlyingCipher;
					c.ProcessBlock(buf, blockSize, @out, outOff);
				}
				else {
					cipher.ProcessBlock(buf, blockSize, @out, outOff);
				}
				JavaSystem.Arraycopy(block, 0, @out, outOff + blockSize, len);
			}
			else {
				JavaSystem.Arraycopy(block, 0, @out, outOff, blockSize);
			}
		}
		else {
			if (bufOff < blockSize) {
				throw new DataLengthException("need at least one block of input for CTS");
			}
			byte[] lastBlock = new byte[blockSize];
			if (bufOff > blockSize) {
				if (cipher is ICbcModeCipher) {
					IBlockCipher c = ((ICbcModeCipher)cipher).UnderlyingCipher;
					c.ProcessBlock(buf, 0, block, 0);
				}
				else {
					cipher.ProcessBlock(buf, 0, block, 0);
				}
				for (int i = blockSize; i != bufOff; i++) {
					lastBlock[i - blockSize] = (byte)((sbyte)block[i - blockSize] ^ (sbyte)buf[i]);
				}
				JavaSystem.Arraycopy(buf, blockSize, block, 0, len);
				cipher.ProcessBlock(block, 0, @out, outOff);
				JavaSystem.Arraycopy(lastBlock, 0, @out, outOff + blockSize, len);
			}
			else {
				cipher.ProcessBlock(buf, 0, block, 0);
				JavaSystem.Arraycopy(block, 0, @out, outOff, blockSize);
			}
		}
		int offset = bufOff;
		Reset();
		return offset;
	}
}
