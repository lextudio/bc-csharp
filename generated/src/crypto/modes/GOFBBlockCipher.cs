namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/// <summary>implements the GOST 28147 OFB counter mode (GCTR).</summary>
public partial class GOfbBlockCipher : StreamBlockCipher {
	private byte[] IV;

	private byte[] ofbV;

	private byte[] ofbOutV;

	private int byteCount;

	private readonly int blockSize;

	private readonly IBlockCipher cipher;

	internal bool firstStep = true;

	internal int N3;

	internal int N4;

	internal const int C1 = 16843012;

	//00000001000000010000000100000100
	internal const int C2 = 16843009;

	//00000001000000010000000100000001
	/// <summary>Basic constructor.</summary>
	/// <param name="cipher">
	/// the block cipher to be used as the basis of the
	/// counter mode (must have a 64 bit block size).
	/// </param>
	public GOfbBlockCipher(IBlockCipher cipher) : base(cipher) {
		this.cipher = cipher;
		this.blockSize = cipher.GetBlockSize();
		if (blockSize != 8) {
			throw new System.ArgumentException("GCTR only for 64 bit block ciphers");
		}
		this.IV = new byte[cipher.GetBlockSize()];
		this.ofbV = new byte[cipher.GetBlockSize()];
		this.ofbOutV = new byte[cipher.GetBlockSize()];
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
		firstStep = true;
		N3 = 0;
		N4 = 0;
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
			// if params is null we reuse the current working key.
			if (ivParam.Parameters != null) {
				cipher.Init(true, ivParam.Parameters);
			}
		}
		else {
			Reset();
			// if params is null we reuse the current working key.
			if (@params != null) {
				cipher.Init(true, @params);
			}
		}
	}

	/// <summary>return the algorithm name and mode.</summary>
	/// <returns>
	/// the name of the underlying algorithm followed by "/GCTR"
	/// and the block size in bits
	/// </returns>
	public override string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/GCTR";
		}
	}

	/// <summary>return the block size we are operating at (in bytes).</summary>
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

	/// <summary>
	/// reset the feedback vector back to the IV and reset the underlying
	/// cipher.
	/// </summary>
	public override void Reset() {
		firstStep = true;
		N3 = 0;
		N4 = 0;
		JavaSystem.Arraycopy(IV, 0, ofbV, 0, IV.Length);
		byteCount = 0;
		cipher.Reset();
	}

	//array of bytes to type int
	private int BytesToint(byte[] @in, int inOff) {
		return (((sbyte)@in[inOff + 3] << 24) & unchecked((int)0xff000000)) + (((sbyte)@in[inOff + 2] << 16) & 0xff0000) + (((sbyte)@in[inOff + 1] << 8) & 0xff00) + (@in[inOff] & 0xff);
	}

	//int to array of bytes
	private void IntTobytes(int num, byte[] @out, int outOff) {
		@out[outOff + 3] = (byte)(num >>> 24);
		@out[outOff + 2] = (byte)(num >>> 16);
		@out[outOff + 1] = (byte)(num >>> 8);
		@out[outOff] = (byte)num;
	}

	protected internal override byte CalculateByte(byte b) {
		if (byteCount == 0) {
			if (firstStep) {
				firstStep = false;
				cipher.ProcessBlock(ofbV, 0, ofbOutV, 0);
				N3 = BytesToint(ofbOutV, 0);
				N4 = BytesToint(ofbOutV, 4);
			}
			N3 += C2;
			N4 += C1;
			if (N4 < C1) {
				if (N4 > 0) {
					N4++;
				}
			}
			IntTobytes(N3, ofbV, 0);
			IntTobytes(N4, ofbV, 4);
			cipher.ProcessBlock(ofbV, 0, ofbOutV, 0);
		}
		byte rv = (byte)((sbyte)ofbOutV[byteCount++] ^ (sbyte)b);
		if (byteCount == blockSize) {
			byteCount = 0;
			//
			// change over the input block.
			//
			JavaSystem.Arraycopy(ofbV, blockSize, ofbV, 0, ofbV.Length - blockSize);
			JavaSystem.Arraycopy(ofbOutV, 0, ofbV, ofbV.Length - blockSize, blockSize);
		}
		return rv;
	}
}
