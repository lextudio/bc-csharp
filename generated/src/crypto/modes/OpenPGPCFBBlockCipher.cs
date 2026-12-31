namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/// <summary>
/// Implements OpenPGP's rather strange version of Cipher-FeedBack (CFB) mode
/// on top of a simple cipher. This class assumes the IV has been prepended
/// to the data stream already, and just accomodates the reset after
/// (blockSize + 2) bytes have been read.
/// </summary>
/// <remarks>For further info see <see href="https://www.ietf.org/rfc/rfc2440.html">RFC 2440</see>.</remarks>
public partial class OpenPgpCfbBlockCipher : IBlockCipher {
	private byte[] IV;

	private byte[] FR;

	private byte[] FRE;

	private IBlockCipher cipher;

	private int count;

	private int blockSize;

	private bool forEncryption;

	/// <summary>Basic constructor.</summary>
	/// <param name="cipher">
	/// the block cipher to be used as the basis of the
	/// feedback mode.
	/// </param>
	public OpenPgpCfbBlockCipher(IBlockCipher cipher) {
		this.cipher = cipher;
		this.blockSize = cipher.GetBlockSize();
		this.IV = new byte[blockSize];
		this.FR = new byte[blockSize];
		this.FRE = new byte[blockSize];
	}

	/// <summary>return the underlying block cipher that we are wrapping.</summary>
	/// <returns>the underlying block cipher that we are wrapping.</returns>
	public virtual IBlockCipher UnderlyingCipher {
		get {
			return cipher;
		}
	}

	/// <summary>return the algorithm name and mode.</summary>
	/// <returns>
	/// the name of the underlying algorithm followed by "/OpenPGPCFB"
	/// and the block size in bits.
	/// </returns>
	public virtual string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/OpenPGPCFB";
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
		return (forEncryption) ? EncryptBlock(@in, inOff, @out, outOff) : DecryptBlock(@in, inOff, @out, outOff);
	}

	/// <summary>
	/// reset the chaining vector back to the IV and reset the underlying
	/// cipher.
	/// </summary>
	public virtual void Reset() {
		count = 0;
		JavaSystem.Arraycopy(IV, 0, FR, 0, FR.Length);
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
		Reset();
		cipher.Init(true, @params);
	}

	/// <summary>Encrypt one byte of data according to CFB mode.</summary>
	/// <param name="data">the byte to encrypt</param>
	/// <param name="blockOff">offset in the current block</param>
	/// <returns>the encrypted byte</returns>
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
	private int EncryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if ((inOff + blockSize) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + blockSize) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		if (count > blockSize) {
			FR[blockSize - 2] = @out[outOff] = EncryptByte(@in[inOff], blockSize - 2);
			FR[blockSize - 1] = @out[outOff + 1] = EncryptByte(@in[inOff + 1], blockSize - 1);
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 2; n < blockSize; n++) {
				FR[n - 2] = @out[outOff + n] = EncryptByte(@in[inOff + n], n - 2);
			}
		}
		else if (count == 0) {
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 0; n < blockSize; n++) {
				FR[n] = @out[outOff + n] = EncryptByte(@in[inOff + n], n);
			}
			count += blockSize;
		}
		else if (count == blockSize) {
			cipher.ProcessBlock(FR, 0, FRE, 0);
			@out[outOff] = EncryptByte(@in[inOff], 0);
			@out[outOff + 1] = EncryptByte(@in[inOff + 1], 1);
			//
			// do reset
			//
			JavaSystem.Arraycopy(FR, 2, FR, 0, blockSize - 2);
			JavaSystem.Arraycopy(@out, outOff, FR, blockSize - 2, 2);
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 2; n < blockSize; n++) {
				FR[n - 2] = @out[outOff + n] = EncryptByte(@in[inOff + n], n - 2);
			}
			count += blockSize;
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
	private int DecryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if ((inOff + blockSize) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + blockSize) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		if (count > blockSize) {
			byte inVal = @in[inOff];
			FR[blockSize - 2] = inVal;
			@out[outOff] = EncryptByte(inVal, blockSize - 2);
			inVal = @in[inOff + 1];
			FR[blockSize - 1] = inVal;
			@out[outOff + 1] = EncryptByte(inVal, blockSize - 1);
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 2; n < blockSize; n++) {
				inVal = @in[inOff + n];
				FR[n - 2] = inVal;
				@out[outOff + n] = EncryptByte(inVal, n - 2);
			}
		}
		else if (count == 0) {
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 0; n < blockSize; n++) {
				FR[n] = @in[inOff + n];
				@out[outOff + n] = EncryptByte(@in[inOff + n], n);
			}
			count += blockSize;
		}
		else if (count == blockSize) {
			cipher.ProcessBlock(FR, 0, FRE, 0);
			byte inVal1 = @in[inOff];
			byte inVal2 = @in[inOff + 1];
			@out[outOff] = EncryptByte(inVal1, 0);
			@out[outOff + 1] = EncryptByte(inVal2, 1);
			JavaSystem.Arraycopy(FR, 2, FR, 0, blockSize - 2);
			FR[blockSize - 2] = inVal1;
			FR[blockSize - 1] = inVal2;
			cipher.ProcessBlock(FR, 0, FRE, 0);
			for (int n = 2; n < blockSize; n++) {
				byte inVal = @in[inOff + n];
				FR[n - 2] = inVal;
				@out[outOff + n] = EncryptByte(inVal, n - 2);
			}
			count += blockSize;
		}
		return blockSize;
	}
}
