namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultBufferedBlockCipher = Org.BouncyCastle.Crypto.DefaultBufferedBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/*
 * A wrapper class that allows block ciphers to be used to process data in
 * a piecemeal fashion with PKCS5/PKCS7 padding. The PaddedBlockCipher
 * outputs a block only when the buffer is full and more data is being added,
 * or on a doFinal (unless the current block in the buffer is a pad block).
 * The padding mechanism used is the one outlined in PKCS5/PKCS7.
 *
 * @deprecated use org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher instead.
 */
public partial class PaddedBlockCipher : DefaultBufferedBlockCipher {
	/*
	 * Create a buffered block cipher with, or without, padding.
	 *
	 * @param cipher the underlying block cipher this buffering object wraps.
	 */
	public PaddedBlockCipher(IBlockCipher cipher) {
		this.cipher = cipher;
		buf = new byte[cipher.GetBlockSize()];
		bufOff = 0;
	}

	/*
	 * return the size of the output buffer required for an update plus a
	 * doFinal with an input of len bytes.
	 *
	 * @param len the length of the input.
	 * @return the space required to accommodate a call to update and doFinal
	 * with len bytes of input.
	 */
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

	/*
	 * return the size of the output buffer required for an update
	 * an input of len bytes.
	 *
	 * @param len the length of the input.
	 * @return the space required to accommodate a call to update
	 * with len bytes of input.
	 */
	public override int GetUpdateOutputSize(int len) {
		int total = len + bufOff;
		int leftOver = total % buf.Length;
		if (leftOver == 0) {
			return total - buf.Length;
		}
		return total - leftOver;
	}

	/*
	 * process a single byte, producing an output block if neccessary.
	 *
	 * @param in the input byte.
	 * @param out the space for any output that might be produced.
	 * @param outOff the offset from which the output will be copied.
	 * @throws DataLengthException if there isn't enough space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 */
	public override int ProcessByte(byte @in, byte[] @out, int outOff) {
		int resultLen = 0;
		if (bufOff == buf.Length) {
			resultLen = cipher.ProcessBlock(buf, 0, @out, outOff);
			bufOff = 0;
		}
		buf[bufOff++] = @in;
		return resultLen;
	}

	/*
	 * process an array of bytes, producing output if necessary.
	 *
	 * @param in the input byte array.
	 * @param inOff the offset at which the input data starts.
	 * @param len the number of bytes to be copied out of the input array.
	 * @param out the space for any output that might be produced.
	 * @param outOff the offset from which the output will be copied.
	 * @throws DataLengthException if there isn't enough space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 */
	public override int ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		if (len < 0) {
			throw new System.ArgumentException("Can't have a negative input length!");
		}
		int blockSize = GetBlockSize();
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
			resultLen += cipher.ProcessBlock(buf, 0, @out, outOff);
			bufOff = 0;
			len -= gapLen;
			inOff += gapLen;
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

	/*
	 * Process the last block in the buffer. If the buffer is currently
	 * full and padding needs to be added a call to doFinal will produce
	 * 2 * getBlockSize() bytes.
	 *
	 * @param out the array the block currently being held is copied into.
	 * @param outOff the offset at which the copying starts.
	 * @throws DataLengthException if there is insufficient space in out for
	 * the output or we are decrypting and the input is not block size aligned.
	 * @throws IllegalStateException if the underlying cipher is not
	 * initialised.
	 * @throws InvalidCipherTextException if padding is expected and not found.
	 */
	public override int DoFinal(byte[] @out, int outOff) {
		int blockSize = cipher.GetBlockSize();
		int resultLen = 0;
		if (forEncryption) {
			if (bufOff == blockSize) {
				if ((outOff + 2 * blockSize) > @out.Length) {
					throw new OutputLengthException("output buffer too short");
				}
				resultLen = cipher.ProcessBlock(buf, 0, @out, outOff);
				bufOff = 0;
			}
			//
			// add PKCS7 padding
			//
			byte code = (byte)(blockSize - bufOff);
			while (bufOff < blockSize) {
				buf[bufOff] = code;
				bufOff++;
			}
			resultLen += cipher.ProcessBlock(buf, 0, @out, outOff + resultLen);
		}
		else {
			if (bufOff == blockSize) {
				resultLen = cipher.ProcessBlock(buf, 0, buf, 0);
				bufOff = 0;
			}
			else {
				throw new DataLengthException("last block incomplete in decryption");
			}
			//
			// remove PKCS7 padding
			//
			int count = buf[blockSize - 1] & 0xff;
			if (count > blockSize) {
				throw new InvalidCipherTextException("pad block corrupted");
			}
			resultLen -= count;
			JavaSystem.Arraycopy(buf, 0, @out, outOff, resultLen);
		}
		Reset();
		return resultLen;
	}
}
