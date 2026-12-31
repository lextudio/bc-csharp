namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/// <summary>implements a Output-FeedBack (OFB) mode on top of a simple cipher.</summary>
public partial class OfbBlockCipher : StreamBlockCipher {
	private int byteCount;

	private byte[] IV;

	private byte[] ofbV;

	private byte[] ofbOutV;

	private readonly int blockSize;

	private readonly IBlockCipher cipher;

	/// <summary>Basic constructor.</summary>
	/// <param name="cipher">
	/// the block cipher to be used as the basis of the
	/// feedback mode.
	/// </param>
	/// <param name="bitBlockSize">the block size in bits (note: a multiple of 8)</param>
	public OfbBlockCipher(IBlockCipher cipher, int bitBlockSize) : base(cipher) {
		if (bitBlockSize > (cipher.GetBlockSize() * 8) || bitBlockSize < 8 || bitBlockSize % 8 != 0) {
			throw new System.ArgumentException("0FB" + bitBlockSize + " not supported");
		}
		this.cipher = cipher;
		this.blockSize = bitBlockSize / 8;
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
	/// the name of the underlying algorithm followed by "/OFB"
	/// and the block size in bits
	/// </returns>
	public override string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/OFB" + (blockSize * 8);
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
		JavaSystem.Arraycopy(IV, 0, ofbV, 0, IV.Length);
		byteCount = 0;
		cipher.Reset();
	}

	protected internal override byte CalculateByte(byte @in) {
		if (byteCount == 0) {
			cipher.ProcessBlock(ofbV, 0, ofbOutV, 0);
		}
		byte rv = (byte)((sbyte)ofbOutV[byteCount++] ^ (sbyte)@in);
		if (byteCount == blockSize) {
			byteCount = 0;
			JavaSystem.Arraycopy(ofbV, blockSize, ofbV, 0, ofbV.Length - blockSize);
			JavaSystem.Arraycopy(ofbOutV, 0, ofbV, ofbV.Length - blockSize, blockSize);
		}
		return rv;
	}
}
