namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/*
 * Implements OpenPGP's rather strange version of Cipher-FeedBack (CFB) mode
 * on top of a simple cipher. This class assumes the IV has been prepended
 * to the data stream already, and just accomodates the reset after
 * (blockSize + 2) bytes have been read.
 * <p>
 * For further info see <a href="https://www.ietf.org/rfc/rfc2440.html">RFC 2440</a>.
 */
public partial class OpenPgpCfbBlockCipher : IBlockCipher {
	private byte[] IV;

	private byte[] FR;

	private byte[] FRE;

	private IBlockCipher cipher;

	private int count;

	private int blockSize;

	private bool forEncryption;

	/*
	 * Basic constructor.
	 *
	 * @param cipher the block cipher to be used as the basis of the
	 * feedback mode.
	 */
	public OpenPgpCfbBlockCipher(IBlockCipher cipher) {
		this.cipher = cipher;
		this.blockSize = cipher.GetBlockSize();
		this.IV = new byte[blockSize];
		this.FR = new byte[blockSize];
		this.FRE = new byte[blockSize];
	}

	/*
	 * return the underlying block cipher that we are wrapping.
	 *
	 * @return the underlying block cipher that we are wrapping.
	 */
	public virtual IBlockCipher UnderlyingCipher {
		get {
			return cipher;
		}
	}

	/*
	 * return the algorithm name and mode.
	 *
	 * @return the name of the underlying algorithm followed by "/OpenPGPCFB"
	 * and the block size in bits.
	 */
	public virtual string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/OpenPGPCFB";
		}
	}

	/*
	 * return the block size we are operating at.
	 *
	 * @return the block size we are operating at (in bytes).
	 */
	public virtual int GetBlockSize() {
		return cipher.GetBlockSize();
	}

	/*
	 * Process one block of input from the array in and write it to
	 * the out array.
	 *
	 * @param in the array containing the input data.
	 * @param inOff offset into the in array the data starts at.
	 * @param out the array the output data will be copied into.
	 * @param outOff the offset into the out array the output will start at.
	 * @throws DataLengthException if there isn't enough data in in, or
	 * space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 * @return the number of bytes processed and produced.
	 */
	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		return (forEncryption) ? EncryptBlock(@in, inOff, @out, outOff) : DecryptBlock(@in, inOff, @out, outOff);
	}

	/*
	 * reset the chaining vector back to the IV and reset the underlying
	 * cipher.
	 */
	public virtual void Reset() {
		count = 0;
		JavaSystem.Arraycopy(IV, 0, FR, 0, FR.Length);
		cipher.Reset();
	}

	/*
	 * Initialise the cipher and, possibly, the initialisation vector (IV).
	 * If an IV isn't passed as part of the parameter, the IV will be all zeros.
	 * An IV which is too short is handled in FIPS compliant fashion.
	 *
	 * @param forEncryption if true the cipher is initialised for
	 *  encryption, if false for decryption.
	 * @param params the key and other data required by the cipher.
	 * @throws IllegalArgumentException if the params argument is
	 * inappropriate.
	 */
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		Reset();
		cipher.Init(true, @params);
	}

	/*
	 * Encrypt one byte of data according to CFB mode.
	 * @param data the byte to encrypt
	 * @param blockOff offset in the current block
	 * @return the encrypted byte
	 */
	private byte EncryptByte(byte data, int blockOff) {
		return (byte)((sbyte)FRE[blockOff] ^ (sbyte)data);
	}

	/*
	 * Do the appropriate processing for CFB IV mode encryption.
	 *
	 * @param in the array containing the data to be encrypted.
	 * @param inOff offset into the in array the data starts at.
	 * @param out the array the encrypted data will be copied into.
	 * @param outOff the offset into the out array the output will start at.
	 * @throws DataLengthException if there isn't enough data in in, or
	 * space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 * @return the number of bytes processed and produced.
	 */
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

	/*
	 * Do the appropriate processing for CFB IV mode decryption.
	 *
	 * @param in the array containing the data to be decrypted.
	 * @param inOff offset into the in array the data starts at.
	 * @param out the array the encrypted data will be copied into.
	 * @param outOff the offset into the out array the output will start at.
	 * @throws DataLengthException if there isn't enough data in in, or
	 * space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 * @return the number of bytes processed and produced.
	 */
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
