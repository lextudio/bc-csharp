namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * A wrapper class that allows block ciphers to be used to process data in
 * a piecemeal fashion. The BufferedBlockCipher outputs a block only when the
 * buffer is full and more data is being added, or on a doFinal.
 * <p>
 * Note: in the case where the underlying cipher is either a CFB cipher or an
 * OFB one the last block may not be a multiple of the block size.
 */
public partial class BufferedBlockCipher {
	protected byte[] buf;

	protected int bufOff;

	protected bool forEncryption;

	protected IBlockCipher cipher;

	protected IMultiBlockCipher mbCipher;

	protected bool partialBlockOkay;

	protected bool pgpCFB;

	/*
	 * constructor for subclasses
	 */
	internal BufferedBlockCipher() {
	}

	/*
	 * Create a buffered block cipher without padding.
	 *
	 * @param cipher the underlying block cipher this buffering object wraps.
	 * @deprecated use the constructor on DefaultBufferedBlockCipher.
	 */
	public BufferedBlockCipher(IBlockCipher cipher) {
		this.cipher = cipher;
		if (cipher is IMultiBlockCipher) {
			this.mbCipher = (IMultiBlockCipher)cipher;
			buf = new byte[mbCipher.GetMultiBlockSize()];
		}
		else {
			this.mbCipher = null;
			buf = new byte[cipher.GetBlockSize()];
		}
		bufOff = 0;
		//
		// check if we can handle partial blocks on doFinal.
		//
		string name = cipher.AlgorithmName;
		int idx = name.IndexOfOrdinal('/') + 1;
		pgpCFB = (idx > 0 && name.StartsWithOrdinal("PGP", idx));
		if (pgpCFB || cipher is IStreamCipher) {
			partialBlockOkay = true;
		}
		else {
			partialBlockOkay = (idx > 0 && (name.StartsWithOrdinal("OpenPGP", idx)));
		}
	}

	/*
	 * return the cipher this object wraps.
	 *
	 * @return the cipher this object wraps.
	 */
	public virtual IBlockCipher GetUnderlyingCipher() {
		return cipher;
	}

	/*
	 * initialise the cipher.
	 *
	 * @param forEncryption if true the cipher is initialised for
	 *                      encryption, if false for decryption.
	 * @param params        the key and other data required by the cipher.
	 * @throws IllegalArgumentException if the params argument is
	 *                                  inappropriate.
	 */
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		Reset();
		// some callers always send randomness along, for the paddings
		cipher.Init(forEncryption, @params is global::Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom withRandom ? withRandom.Parameters : @params);
	}

	/*
	 * return the blocksize for the underlying cipher.
	 *
	 * @return the blocksize for the underlying cipher.
	 */
	public virtual int GetBlockSize() {
		return cipher.GetBlockSize();
	}

	/*
	 * return the size of the output buffer required for an update
	 * an input of len bytes.
	 *
	 * @param len the length of the input.
	 * @return the space required to accommodate a call to update
	 * with len bytes of input.
	 */
	public virtual int GetUpdateOutputSize(int len) {
		int total = len + bufOff;
		int leftOver;
		if (pgpCFB) {
			if (forEncryption) {
				leftOver = total % buf.Length - (cipher.GetBlockSize() + 2);
			}
			else {
				leftOver = total % buf.Length;
			}
		}
		else {
			leftOver = total % buf.Length;
		}
		return total - leftOver;
	}

	/*
	 * return the size of the output buffer required for an update plus a
	 * doFinal with an input of 'length' bytes.
	 *
	 * @param length the length of the input.
	 * @return the space required to accommodate a call to update and doFinal
	 * with 'length' bytes of input.
	 */
	public virtual int GetOutputSize(int length) {
		if (pgpCFB && forEncryption) {
			return length + bufOff + (cipher.GetBlockSize() + 2);
		}
		// Note: Can assume partialBlockOkay is true for purposes of this calculation
		return length + bufOff;
	}

	/*
	 * process a single byte, producing an output block if necessary.
	 *
	 * @param in the input byte.
	 * @param out the space for any output that might be produced.
	 * @param outOff the offset from which the output will be copied.
	 * @return the number of output bytes copied to out.
	 * @throws DataLengthException if there isn't enough space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 */
	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		int resultLen = 0;
		buf[bufOff++] = @in;
		if (bufOff == buf.Length) {
			resultLen = ProcessBuffer(@out, outOff);
		}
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
	 * @return the number of output bytes copied to out.
	 * @throws DataLengthException if there isn't enough space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 */
	public virtual int ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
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
			if (bufOff != 0) {
				JavaSystem.Arraycopy(@in, inOff, buf, bufOff, gapLen);
				inOff += gapLen;
				len -= gapLen;
			}
			if (@in == @out) {
				@in = new byte[len];
				JavaSystem.Arraycopy(@out, inOff, @in, 0, len);
				inOff = 0;
			}
			// if bufOff non-zero buffer must now be full
			if (bufOff != 0) {
				resultLen += ProcessBuffer(@out, outOff);
			}
			if (mbCipher != null) {
				int blockCount = (len / mbCipher.GetMultiBlockSize()) * (mbCipher.GetMultiBlockSize() / blockSize);
				if (blockCount > 0) {
					resultLen += mbCipher.ProcessBlocks(@in, inOff, blockCount, @out, outOff + resultLen);
					int processed = blockCount * blockSize;
					len -= processed;
					inOff += processed;
				}
			}
			else {
				while (len > buf.Length) {
					resultLen += cipher.ProcessBlock(@in, inOff, @out, outOff + resultLen);
					len -= blockSize;
					inOff += blockSize;
				}
			}
		}
		JavaSystem.Arraycopy(@in, inOff, buf, bufOff, len);
		bufOff += len;
		if (bufOff == buf.Length) {
			resultLen += ProcessBuffer(@out, outOff + resultLen);
		}
		return resultLen;
	}

	private int ProcessBuffer(byte[] @out, int outOff) {
		bufOff = 0;
		if (mbCipher != null) {
			return mbCipher.ProcessBlocks(buf, 0, buf.Length / mbCipher.GetBlockSize(), @out, outOff);
		}
		else {
			return cipher.ProcessBlock(buf, 0, @out, outOff);
		}
	}

	/*
	 * Process the last block in the buffer.
	 *
	 * @param out    the array the block currently being held is copied into.
	 * @param outOff the offset at which the copying starts.
	 * @return the number of output bytes copied to out.
	 * @throws DataLengthException        if there is insufficient space in out for
	 *                                    the output, or the input is not block size aligned and should be.
	 * @throws IllegalStateException      if the underlying cipher is not
	 *                                    initialised.
	 * @throws InvalidCipherTextException if padding is expected and not found.
	 * @throws DataLengthException        if the input is not block size
	 *                                    aligned.
	 */
	public virtual int DoFinal(byte[] @out, int outOff) {
		try {
			int resultLen = 0;
			if (outOff + bufOff > @out.Length) {
				throw new OutputLengthException("output buffer too short for doFinal()");
			}
			if (bufOff != 0) {
				int index = 0;
				if (mbCipher != null) {
					int nBlocks = bufOff / mbCipher.GetBlockSize();
					resultLen += mbCipher.ProcessBlocks(buf, 0, nBlocks, @out, outOff);
					index = nBlocks * mbCipher.GetBlockSize();
				}
				if (bufOff != index) {
					if (!partialBlockOkay) {
						throw new DataLengthException("data not block size aligned");
					}
					cipher.ProcessBlock(buf, index, buf, index);
					JavaSystem.Arraycopy(buf, index, @out, outOff + resultLen, bufOff - index);
					resultLen += bufOff - index;
					bufOff = 0;
				}
			}
			return resultLen;
		}
		finally {
			Reset();
		}
	}

	/*
	 * Reset the buffer and cipher. After resetting the object is in the same
	 * state as it was after the last init (if there was one).
	 */
	public virtual void Reset() {
		//
		// clean the buffer.
		//
		for (int i = 0; i < buf.Length; i++) {
			buf[i] = 0;
		}
		bufOff = 0;
		//
		// reset the underlying cipher.
		//
		cipher.Reset();
	}
}
