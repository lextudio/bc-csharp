namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultMultiBlockCipher = Org.BouncyCastle.Crypto.DefaultMultiBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>implements Cipher-Block-Chaining (CBC) mode on top of a simple cipher.</summary>
public partial class CbcBlockCipher : DefaultMultiBlockCipher, ICbcModeCipher {
	private byte[] IV;

	private byte[] cbcV;

	private byte[] cbcNextV;

	private int blockSize;

	private IBlockCipher cipher = null;

	private bool encrypting;

	/// <summary>Return a new CBC mode cipher based on the passed in base cipher</summary>
	/// <param name="cipher">the base cipher for the CBC mode.</param>
	public static ICbcModeCipher NewInstance(IBlockCipher cipher) {
		return new CbcBlockCipher(cipher);
	}

	/// <summary>Basic constructor.</summary>
	/// <param name="cipher">the block cipher to be used as the basis of chaining.</param>
	/// <remarks>Deprecated. use the CBCBlockCipher.newInstance() static method.</remarks>
	public CbcBlockCipher(IBlockCipher cipher) {
		this.cipher = cipher;
		this.blockSize = cipher.GetBlockSize();
		this.IV = new byte[blockSize];
		this.cbcV = new byte[blockSize];
		this.cbcNextV = new byte[blockSize];
	}

	/// <summary>return the underlying block cipher that we are wrapping.</summary>
	/// <returns>the underlying block cipher that we are wrapping.</returns>
	public virtual IBlockCipher UnderlyingCipher {
		get {
			return cipher;
		}
	}

	/// <summary>
	/// Initialise the cipher and, possibly, the initialisation vector (IV).
	/// If an IV isn't passed as part of the parameter, the IV will be all zeros.
	/// </summary>
	/// <param name="encrypting">
	/// if true the cipher is initialised for
	///  encryption, if false for decryption.
	/// </param>
	/// <param name="params">the key and other data required by the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public override void Init(bool encrypting, ICipherParameters @params) {
		bool oldEncrypting = this.encrypting;
		this.encrypting = encrypting;
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParam = (ParametersWithIV)@params;
			byte[] iv = ivParam.IV;
			if (iv.Length != blockSize) {
				throw new System.ArgumentException("initialisation vector must be the same length as block size");
			}
			JavaSystem.Arraycopy(iv, 0, IV, 0, iv.Length);
			@params = ivParam.Parameters;
		}
		else {
			Arrays.Fill(IV, unchecked((byte)(0)));
		}
		Reset();
		// if null it's an IV changed only (key is to be reused).
		if (@params != null) {
			cipher.Init(encrypting, @params);
		}
		else if (oldEncrypting != encrypting) {
			throw new System.ArgumentException("cannot change encrypting state without providing key.");
		}
	}

	/// <summary>return the algorithm name and mode.</summary>
	/// <returns>the name of the underlying algorithm followed by "/CBC".</returns>
	public override string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/CBC";
		}
	}

	/// <summary>return the block size of the underlying cipher.</summary>
	/// <returns>the block size of the underlying cipher.</returns>
	public override int GetBlockSize() {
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
	public override int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		return (encrypting) ? EncryptBlock(@in, inOff, @out, outOff) : DecryptBlock(@in, inOff, @out, outOff);
	}

	/// <summary>
	/// reset the chaining vector back to the IV and reset the underlying
	/// cipher.
	/// </summary>
	public override void Reset() {
		JavaSystem.Arraycopy(IV, 0, cbcV, 0, IV.Length);
		Arrays.Fill(cbcNextV, unchecked((byte)(0)));
		cipher.Reset();
	}

	/// <summary>Do the appropriate chaining step for CBC mode encryption.</summary>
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
		/*
		 * XOR the cbcV and the input,
		 * then encrypt the cbcV
		 */
		for (int i = 0; i < blockSize; i++) {
			cbcV[i] ^= @in[inOff + i];
		}
		int length = cipher.ProcessBlock(cbcV, 0, @out, outOff);
		/*
		 * copy ciphertext to cbcV
		 */
		JavaSystem.Arraycopy(@out, outOff, cbcV, 0, cbcV.Length);
		return length;
	}

	/// <summary>Do the appropriate chaining step for CBC mode decryption.</summary>
	/// <param name="in">the array containing the data to be decrypted.</param>
	/// <param name="inOff">offset into the in array the data starts at.</param>
	/// <param name="out">the array the decrypted data will be copied into.</param>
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
		JavaSystem.Arraycopy(@in, inOff, cbcNextV, 0, blockSize);
		int length = cipher.ProcessBlock(@in, inOff, @out, outOff);
		/*
		 * XOR the cbcV and the output
		 */
		for (int i = 0; i < blockSize; i++) {
			@out[outOff + i] ^= cbcV[i];
		}
		/*
		 * swap the back up buffer into next position
		 */
		byte[] tmp;
		tmp = cbcV;
		cbcV = cbcNextV;
		cbcNextV = tmp;
		return length;
	}
}
