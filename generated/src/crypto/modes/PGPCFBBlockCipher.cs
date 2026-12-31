namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// Implements OpenPGP's rather strange version of Cipher-FeedBack (CFB) mode on top of a simple cipher. For further info see <see href="https://www.ietf.org/rfc/rfc2440.html">RFC 2440</see>.
/// </summary>
public partial class PgpCfbBlockCipher : IBlockCipher {
	private byte[] IV;

	private byte[] FR;

	private byte[] FRE;

	private byte[] tmp;

	private IBlockCipher cipher;

	private int count;

	private int blockSize;

	private bool forEncryption;

	private bool inlineIv;

	// if false we don't need to prepend an IV
	/// <summary>Basic constructor.</summary>
	/// <param name="cipher">
	/// the block cipher to be used as the basis of the
	/// feedback mode.
	/// </param>
	/// <param name="inlineIv">if true this is for PGP CFB with a prepended iv.</param>
	public PgpCfbBlockCipher(IBlockCipher cipher, bool inlineIv) {
		this.cipher = cipher;
		this.inlineIv = inlineIv;
		this.blockSize = cipher.GetBlockSize();
		this.IV = new byte[blockSize];
		this.FR = new byte[blockSize];
		this.FRE = new byte[blockSize];
		this.tmp = new byte[blockSize];
	}

	/// <summary>return the underlying block cipher that we are wrapping.</summary>
	/// <value>the underlying block cipher that we are wrapping.</value>
	public virtual IBlockCipher UnderlyingCipher {
		get {
			return cipher;
		}
	}

	/// <summary>return the algorithm name and mode.</summary>
	/// <returns>
	/// the name of the underlying algorithm followed by "/PGPCFB"
	/// and the block size in bits.
	/// </returns>
	public virtual string AlgorithmName {
		get {
			if (inlineIv) {
				return cipher.AlgorithmName + "/PGPCFBwithIV";
			}
			else {
				return cipher.AlgorithmName + "/PGPCFB";
			}
		}
	}

	/// <summary>return the block size we are operating at.</summary>
	/// <returns>the block size we are operating at (in bytes).</returns>
	public virtual int GetBlockSize() {
		return cipher.GetBlockSize();
	}

	/// <summary>
	/// Process one block of input from the array in and write it to
	/// the out array.
	/// </summary>
	/// <param name="in">the array containing the input data.</param>
	/// <param name="inOff">offset into the in array the data starts at.</param>
	/// <param name="out">the array the output data will be copied into.</param>
	/// <param name="outOff">the offset into the out array the output will start at.</param>
	/// <exception cref="DataLengthException">
	/// if there isn't enough data in in, or
	/// space in out.
	/// </exception>
	/// <returns>the number of bytes processed and produced.</returns>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher isn't initialised.</remarks>
	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (inlineIv) {
			return (forEncryption) ? EncryptBlockWithIV(@in, inOff, @out, outOff) : DecryptBlockWithIV(@in, inOff, @out, outOff);
		}
		else {
			return (forEncryption) ? EncryptBlock(@in, inOff, @out, outOff) : DecryptBlock(@in, inOff, @out, outOff);
		}
	}

	/// <summary>
	/// reset the chaining vector back to the IV and reset the underlying
	/// cipher.
	/// </summary>
	public virtual void Reset() {
		count = 0;
		for (int i = 0; i != FR.Length; i++) {
			if (inlineIv) {
				FR[i] = 0;
			}
			else {
				FR[i] = IV[i];
				// if simple mode, key is IV (even if this is zero)
			}
		}
		cipher.Reset();
	}

	/// <summary>
	/// Initialise the cipher and, possibly, the initialisation vector (IV).
	/// If an IV isn't passed as part of the parameter, the IV will be all zeros.
	/// An IV which is too short is handled in FIPS compliant fashion.
	/// </summary>
	/// <param name="forEncryption">
	/// if true the cipher is initialised for
	///  encryption, if false for decryption.
	/// </param>
	/// <param name="params">the key and other data required by the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParam = (ParametersWithIV)@params;
			byte[] iv = ivParam.IV;
			if (iv.Length < IV.Length) {
				// prepend the supplied IV with zeros (per FIPS PUB 81)
				JavaSystem.Arraycopy(iv, 0, IV, IV.Length - iv.Length, iv.Length);
				for (int i = 0; i < IV.Length - iv.Length; i++) {
					IV[i] = 0;
				}
			}
			else {
				JavaSystem.Arraycopy(iv, 0, IV, 0, IV.Length);
			}
			Reset();
			cipher.Init(true, ivParam.Parameters);
		}
		else {
			Reset();
			cipher.Init(true, @params);
		}
	}

	/// <summary>Encrypt one byte of data according to CFB mode.</summary>
	/// <param name="data">the byte to encrypt</param>
	/// <param name="blockOff">where am i in the current block, determines when to resync the block</param>
	private byte EncryptByte(byte data, int blockOff) {
		return (byte)((sbyte)FRE[blockOff] ^ (sbyte)data);
	}

	/// <summary>Do the appropriate processing for CFB IV mode encryption.</summary>
	/// <param name="in">the array containing the data to be encrypted.</param>
	/// <param name="inOff">offset into the in array the data starts at.</param>
	/// <param name="out">the array the encrypted data will be copied into.</param>
	/// <param name="outOff">the offset into the out array the output will start at.</param>
	/// <exception cref="DataLengthException">
	/// if there isn't enough data in in, or
	/// space in out.
	/// </exception>
	/// <returns>the number of bytes processed and produced.</returns>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher isn't initialised.</remarks>
	private int EncryptBlockWithIV(byte[] @in, int inOff, byte[] @out, int outOff) {
		if ((inOff + blockSize) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if (count == 0) {
			if ((outOff + 2 * blockSize + 2) > @out.Length) {
				throw new OutputLengthException("output buffer too short");
			}
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 0; n < blockSize; n++) {
				@out[outOff + n] = EncryptByte(IV[n], n);
			}
			JavaSystem.Arraycopy(@out, outOff, FR, 0, blockSize);
			cipher.ProcessBlock(FR, 0, FRE, 0);
			@out[outOff + blockSize] = EncryptByte(IV[blockSize - 2], 0);
			@out[outOff + blockSize + 1] = EncryptByte(IV[blockSize - 1], 1);
			JavaSystem.Arraycopy(@out, outOff + 2, FR, 0, blockSize);
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 0; n < blockSize; n++) {
				@out[outOff + blockSize + 2 + n] = EncryptByte(@in[inOff + n], n);
			}
			JavaSystem.Arraycopy(@out, outOff + blockSize + 2, FR, 0, blockSize);
			count += 2 * blockSize + 2;
			return 2 * blockSize + 2;
		}
		else if (count >= blockSize + 2) {
			if ((outOff + blockSize) > @out.Length) {
				throw new OutputLengthException("output buffer too short");
			}
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 0; n < blockSize; n++) {
				@out[outOff + n] = EncryptByte(@in[inOff + n], n);
			}
			JavaSystem.Arraycopy(@out, outOff, FR, 0, blockSize);
		}
		return blockSize;
	}

	/// <summary>Do the appropriate processing for CFB IV mode decryption.</summary>
	/// <param name="in">the array containing the data to be decrypted.</param>
	/// <param name="inOff">offset into the in array the data starts at.</param>
	/// <param name="out">the array the encrypted data will be copied into.</param>
	/// <param name="outOff">the offset into the out array the output will start at.</param>
	/// <exception cref="DataLengthException">
	/// if there isn't enough data in in, or
	/// space in out.
	/// </exception>
	/// <returns>the number of bytes processed and produced.</returns>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher isn't initialised.</remarks>
	private int DecryptBlockWithIV(byte[] @in, int inOff, byte[] @out, int outOff) {
		if ((inOff + blockSize) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + blockSize) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		if (count == 0) {
			for (int n = 0; n < blockSize; n++) {
				FR[n] = @in[inOff + n];
			}
			cipher.ProcessBlock(FR, 0, FRE, 0);
			count += blockSize;
			return 0;
		}
		else if (count == blockSize) {
			// copy in buffer so that this mode works if in and out are the same
			JavaSystem.Arraycopy(@in, inOff, tmp, 0, blockSize);
			JavaSystem.Arraycopy(FR, 2, FR, 0, blockSize - 2);
			FR[blockSize - 2] = tmp[0];
			FR[blockSize - 1] = tmp[1];
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 0; n < blockSize - 2; n++) {
				@out[outOff + n] = EncryptByte(tmp[n + 2], n);
			}
			JavaSystem.Arraycopy(tmp, 2, FR, 0, blockSize - 2);
			count += 2;
			return blockSize - 2;
		}
		else if (count >= blockSize + 2) {
			// copy in buffer so that this mode works if in and out are the same
			JavaSystem.Arraycopy(@in, inOff, tmp, 0, blockSize);
			@out[outOff + 0] = EncryptByte(tmp[0], blockSize - 2);
			@out[outOff + 1] = EncryptByte(tmp[1], blockSize - 1);
			JavaSystem.Arraycopy(tmp, 0, FR, blockSize - 2, 2);
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 0; n < blockSize - 2; n++) {
				@out[outOff + n + 2] = EncryptByte(tmp[n + 2], n);
			}
			JavaSystem.Arraycopy(tmp, 2, FR, 0, blockSize - 2);
		}
		return blockSize;
	}

	/// <summary>Do the appropriate processing for CFB mode encryption.</summary>
	/// <param name="in">the array containing the data to be encrypted.</param>
	/// <param name="inOff">offset into the in array the data starts at.</param>
	/// <param name="out">the array the encrypted data will be copied into.</param>
	/// <param name="outOff">the offset into the out array the output will start at.</param>
	/// <exception cref="DataLengthException">
	/// if there isn't enough data in in, or
	/// space in out.
	/// </exception>
	/// <returns>the number of bytes processed and produced.</returns>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher isn't initialised.</remarks>
	private int EncryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if ((inOff + blockSize) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + blockSize) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		cipher.ProcessBlock(FR, 0, FRE, 0);
		for (int n = 0; n < blockSize; n++) {
			@out[outOff + n] = EncryptByte(@in[inOff + n], n);
		}
		for (int n = 0; n < blockSize; n++) {
			FR[n] = @out[outOff + n];
		}
		return blockSize;
	}

	/// <summary>Do the appropriate processing for CFB mode decryption.</summary>
	/// <param name="in">the array containing the data to be decrypted.</param>
	/// <param name="inOff">offset into the in array the data starts at.</param>
	/// <param name="out">the array the encrypted data will be copied into.</param>
	/// <param name="outOff">the offset into the out array the output will start at.</param>
	/// <exception cref="DataLengthException">
	/// if there isn't enough data in in, or
	/// space in out.
	/// </exception>
	/// <returns>the number of bytes processed and produced.</returns>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher isn't initialised.</remarks>
	private int DecryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if ((inOff + blockSize) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + blockSize) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		cipher.ProcessBlock(FR, 0, FRE, 0);
		for (int n = 0; n < blockSize; n++) {
			@out[outOff + n] = EncryptByte(@in[inOff + n], n);
		}
		for (int n = 0; n < blockSize; n++) {
			FR[n] = @in[inOff + n];
		}
		return blockSize;
	}
}
