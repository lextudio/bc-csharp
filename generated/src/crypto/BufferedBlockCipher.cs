namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A wrapper class that allows block ciphers to be used to process data in
/// a piecemeal fashion. The BufferedBlockCipher outputs a block only when the
/// buffer is full and more data is being added, or on a doFinal.
/// </summary>
/// <remarks>
/// Note: in the case where the underlying cipher is either a CFB cipher or an
/// OFB one the last block may not be a multiple of the block size.
/// </remarks>
public partial class BufferedBlockCipher {
	protected byte[] buf;

	protected int bufOff;

	protected bool forEncryption;

	protected IBlockCipher cipher;

	protected IMultiBlockCipher mbCipher;

	protected bool partialBlockOkay;

	protected bool pgpCFB;

	/// <summary>constructor for subclasses</summary>
	internal BufferedBlockCipher() {
	}

	/// <summary>Create a buffered block cipher without padding.</summary>
	/// <param name="cipher">the underlying block cipher this buffering object wraps.</param>
	/// <remarks>Deprecated. use the constructor on DefaultBufferedBlockCipher.</remarks>
	public BufferedBlockCipher(IBlockCipher cipher) {
		this.cipher = cipher;
		if (cipher is IMultiBlockCipher) {
			this.mbCipher = (IMultiBlockCipher)cipher;
			buf = new byte[mbCipher.MultiBlockSize];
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

	/// <summary>return the cipher this object wraps.</summary>
	/// <value>the cipher this object wraps.</value>
	public virtual IBlockCipher UnderlyingCipher {
		get {
			return cipher;
		}
	}

	/// <summary>initialise the cipher.</summary>
	/// <param name="forEncryption">
	/// if true the cipher is initialised for
	///                      encryption, if false for decryption.
	/// </param>
	/// <param name="params">the key and other data required by the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	///                                  inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		Reset();
		// some callers always send randomness along, for the paddings
		cipher.Init(forEncryption, @params is global::Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom withRandom ? withRandom.Parameters : @params);
	}

	/// <summary>return the blocksize for the underlying cipher.</summary>
	/// <value>the blocksize for the underlying cipher.</value>
	public virtual int BlockSize {
		get {
			return cipher.GetBlockSize();
		}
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

	/// <summary>
	/// return the size of the output buffer required for an update plus a
	/// doFinal with an input of 'length' bytes.
	/// </summary>
	/// <param name="length">the length of the input.</param>
	/// <returns>
	/// the space required to accommodate a call to update and doFinal
	/// with 'length' bytes of input.
	/// </returns>
	public virtual int GetOutputSize(int length) {
		if (pgpCFB && forEncryption) {
			return length + bufOff + (cipher.GetBlockSize() + 2);
		}
		// Note: Can assume partialBlockOkay is true for purposes of this calculation
		return length + bufOff;
	}

	/// <summary>process a single byte, producing an output block if necessary.</summary>
	/// <param name="in">the input byte.</param>
	/// <param name="out">the space for any output that might be produced.</param>
	/// <param name="outOff">the offset from which the output will be copied.</param>
	/// <returns>the number of output bytes copied to out.</returns>
	/// <exception cref="DataLengthException">if there isn't enough space in out.</exception>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher isn't initialised.</remarks>
	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		int resultLen = 0;
		buf[bufOff++] = @in;
		if (bufOff == buf.Length) {
			resultLen = ProcessBuffer(@out, outOff);
		}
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
	public virtual int ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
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
				int blockCount = (len / mbCipher.MultiBlockSize) * (mbCipher.MultiBlockSize / blockSize);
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

	/// <summary>Process the last block in the buffer.</summary>
	/// <param name="out">the array the block currently being held is copied into.</param>
	/// <param name="outOff">the offset at which the copying starts.</param>
	/// <returns>the number of output bytes copied to out.</returns>
	/// <exception cref="DataLengthException">
	/// if there is insufficient space in out for
	///                                    the output, or the input is not block size aligned and should be.
	/// </exception>
	/// <exception cref="InvalidCipherTextException">if padding is expected and not found.</exception>
	/// <exception cref="DataLengthException">
	/// if the input is not block size
	///                                    aligned.
	/// </exception>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if the underlying cipher is not
	///                                    initialised.
	/// </remarks>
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

	/// <summary>
	/// Reset the buffer and cipher. After resetting the object is in the same
	/// state as it was after the last init (if there was one).
	/// </summary>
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
