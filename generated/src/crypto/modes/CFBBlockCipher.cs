namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/// <summary>implements a Cipher-FeedBack (CFB) mode on top of a simple cipher.</summary>
public partial class CfbBlockCipher : StreamBlockCipher, ICfbModeCipher {
	private byte[] IV;

	private byte[] cfbV;

	private byte[] cfbOutV;

	private byte[] inBuf;

	private int blockSize;

	private IBlockCipher cipher = null;

	private bool encrypting;

	private int byteCount;

	/// <summary>Return a new CFB mode cipher based on the passed in base cipher</summary>
	/// <param name="cipher">the base cipher for the CFB mode.</param>
	/// <param name="blockSize">the block size (in bits) used for the CFB mode.</param>
	public static ICfbModeCipher NewInstance(IBlockCipher cipher, int blockSize) {
		return new CfbBlockCipher(cipher, blockSize);
	}

	/// <summary>Basic constructor.</summary>
	/// <param name="cipher">
	/// the block cipher to be used as the basis of the
	/// feedback mode.
	/// </param>
	/// <param name="bitBlockSize">the block size in bits (note: a multiple of 8)</param>
	/// <remarks>Deprecated. use the equivalent CFBBlockCipher.newInstance() static method.</remarks>
	public CfbBlockCipher(IBlockCipher cipher, int bitBlockSize) : base(cipher) {
		if (bitBlockSize > (cipher.GetBlockSize() * 8) || bitBlockSize < 8 || bitBlockSize % 8 != 0) {
			throw new System.ArgumentException("CFB" + bitBlockSize + " not supported");
		}
		this.cipher = cipher;
		this.blockSize = bitBlockSize / 8;
		this.IV = new byte[cipher.GetBlockSize()];
		this.cfbV = new byte[cipher.GetBlockSize()];
		this.cfbOutV = new byte[cipher.GetBlockSize()];
		this.inBuf = new byte[blockSize];
	}

	/// <summary>
	/// Initialise the cipher and, possibly, the initialisation vector (IV).
	/// If an IV isn't passed as part of the parameter, the IV will be all zeros.
	/// An IV which is too short is handled in FIPS compliant fashion.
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
		this.encrypting = encrypting;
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
			// if null it's an IV changed only.
			if (ivParam.Parameters != null) {
				cipher.Init(true, ivParam.Parameters);
			}
		}
		else {
			Reset();
			// if it's null, key is to be reused.
			if (@params != null) {
				cipher.Init(true, @params);
			}
		}
	}

	/// <summary>return the algorithm name and mode.</summary>
	/// <returns>
	/// the name of the underlying algorithm followed by "/CFB"
	/// and the block size in bits.
	/// </returns>
	public override string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/CFB" + (blockSize * 8);
		}
	}

	protected internal override byte CalculateByte(byte @in) {
		return (encrypting) ? EncryptByte(@in) : DecryptByte(@in);
	}

	private byte EncryptByte(byte @in) {
		if (byteCount == 0) {
			cipher.ProcessBlock(cfbV, 0, cfbOutV, 0);
		}
		byte rv = (byte)((sbyte)cfbOutV[byteCount] ^ (sbyte)@in);
		inBuf[byteCount++] = rv;
		if (byteCount == blockSize) {
			byteCount = 0;
			JavaSystem.Arraycopy(cfbV, blockSize, cfbV, 0, cfbV.Length - blockSize);
			JavaSystem.Arraycopy(inBuf, 0, cfbV, cfbV.Length - blockSize, blockSize);
		}
		return rv;
	}

	private byte DecryptByte(byte @in) {
		if (byteCount == 0) {
			cipher.ProcessBlock(cfbV, 0, cfbOutV, 0);
		}
		inBuf[byteCount] = @in;
		byte rv = (byte)((sbyte)cfbOutV[byteCount++] ^ (sbyte)@in);
		if (byteCount == blockSize) {
			byteCount = 0;
			JavaSystem.Arraycopy(cfbV, blockSize, cfbV, 0, cfbV.Length - blockSize);
			JavaSystem.Arraycopy(inBuf, 0, cfbV, cfbV.Length - blockSize, blockSize);
		}
		return rv;
	}

	/// <summary>return the block size we are operating at.</summary>
	/// <returns>the block size we are operating at (in bytes).</returns>
	public override int GetBlockSize() {
		return blockSize;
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
		ProcessBytes(@in, inOff, blockSize, @out, outOff);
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
	public virtual int EncryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		ProcessBytes(@in, inOff, blockSize, @out, outOff);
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
	public virtual int DecryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		ProcessBytes(@in, inOff, blockSize, @out, outOff);
		return blockSize;
	}

	/// <summary>Return the current state of the initialisation vector.</summary>
	/// <value>current IV</value>
	public virtual byte[] CurrentIV {
		get {
			return Arrays.Clone(cfbV);
		}
	}

	/// <summary>
	/// reset the chaining vector back to the IV and reset the underlying
	/// cipher.
	/// </summary>
	public override void Reset() {
		JavaSystem.Arraycopy(IV, 0, cfbV, 0, IV.Length);
		Arrays.Fill(inBuf, unchecked((byte)(0)));
		byteCount = 0;
		cipher.Reset();
	}
}
