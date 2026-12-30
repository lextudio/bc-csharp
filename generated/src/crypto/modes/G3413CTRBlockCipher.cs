namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/*
 * implements the GOST 3412 2015 CTR counter mode (GCTR).
 */
public partial class G3413ctrBlockCipher : StreamBlockCipher {
	private readonly int s;

	private byte[] CTR;

	private byte[] IV;

	private byte[] buf;

	private readonly int blockSize;

	private readonly IBlockCipher cipher;

	private int byteCount = 0;

	private bool initialized;

	/*
	 * Basic constructor.
	 *
	 * @param cipher the block cipher to be used as the basis of the
	 *               counter mode (must have a 64 bit block size).
	 */
	public G3413ctrBlockCipher(IBlockCipher cipher) : this(cipher, cipher.GetBlockSize() * 8) {
	}

	/*
	 * Basic constructor.
	 *
	 * @param cipher       the block cipher to be used as the basis of the
	 *                     counter mode (must have a 64 bit block size).
	 * @param bitBlockSize basic unit (defined as s)
	 */
	public G3413ctrBlockCipher(IBlockCipher cipher, int bitBlockSize) : base(cipher) {
		if (bitBlockSize < 0 || bitBlockSize > cipher.GetBlockSize() * 8) {
			throw new System.ArgumentException("Parameter bitBlockSize must be in range 0 < bitBlockSize <= " + cipher.GetBlockSize() * 8);
		}
		this.cipher = cipher;
		this.blockSize = cipher.GetBlockSize();
		this.s = bitBlockSize / 8;
		CTR = new byte[blockSize];
	}

	/*
	 * Initialise the cipher and, possibly, the initialisation vector (IV).
	 * If an IV isn't passed as part of the parameter, the IV will be all zeros.
	 * An IV which is too short is handled in FIPS compliant fashion.
	 *
	 * @param encrypting if true the cipher is initialised for
	 *                   encryption, if false for decryption.
	 * @param params     the key and other data required by the cipher.
	 * @throws IllegalArgumentException if the params argument is
	 * inappropriate.
	 */
	public override void Init(bool encrypting, ICipherParameters @params) {
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParam = (ParametersWithIV)@params;
			InitArrays();
			IV = Arrays.Clone(ivParam.GetIV());
			if (IV.Length != blockSize / 2) {
				throw new System.ArgumentException("Parameter IV length must be == blockSize/2");
			}
			JavaSystem.Arraycopy(IV, 0, CTR, 0, IV.Length);
			for (int i = IV.Length; i < blockSize; i++) {
				CTR[i] = 0;
			}
			// if null it's an IV changed only.
			if (ivParam.Parameters != null) {
				cipher.Init(true, ivParam.Parameters);
			}
		}
		else {
			InitArrays();
			// if it's null, key is to be reused.
			if (@params != null) {
				cipher.Init(true, @params);
			}
		}
		initialized = true;
	}

	private void InitArrays() {
		IV = new byte[blockSize / 2];
		CTR = new byte[blockSize];
		buf = new byte[s];
	}

	/*
	 * return the algorithm name and mode.
	 *
	 * @return the name of the underlying algorithm followed by "/GCTR"
	 * and the block size in bits
	 */
	public override string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/GCTR";
		}
	}

	/*
	 * return the block size we are operating at (in bytes).
	 *
	 * @return the block size we are operating at (in bytes).
	 */
	public override int GetBlockSize() {
		return s;
	}

	/*
	 * Process one block of input from the array in and write it to
	 * the out array.
	 *
	 * @param in     the array containing the input data.
	 * @param inOff  offset into the in array the data starts at.
	 * @param out    the array the output data will be copied into.
	 * @param outOff the offset into the out array the output will start at.
	 * @return the number of bytes processed and produced.
	 * @throws DataLengthException if there isn't enough data in in, or
	 * space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 */
	public override int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		ProcessBytes(@in, inOff, s, @out, outOff);
		return s;
	}

	protected internal override byte CalculateByte(byte @in) {
		if (byteCount == 0) {
			buf = GenerateBuf();
		}
		byte rv = (byte)((sbyte)buf[byteCount] ^ (sbyte)@in);
		byteCount++;
		if (byteCount == s) {
			byteCount = 0;
			GenerateCTR();
		}
		return rv;
	}

	private void GenerateCTR() {
		int start = CTR.Length - 1;
		while (++CTR[start] == 0) {
			start--;
			if (start == IV.Length - 1) {
				throw new System.InvalidOperationException("attempt to process too many blocks");
			}
		}
	}

	private byte[] GenerateBuf() {
		byte[] encryptedCTR = new byte[CTR.Length];
		cipher.ProcessBlock(CTR, 0, encryptedCTR, 0);
		return Gost3413CipherUtil.MSB(encryptedCTR, s);
	}

	/*
	 * reset the feedback vector back to the IV and reset the underlying
	 * cipher.
	 */
	public override void Reset() {
		if (initialized) {
			JavaSystem.Arraycopy(IV, 0, CTR, 0, IV.Length);
			for (int i = IV.Length; i < blockSize; i++) {
				CTR[i] = 0;
			}
			byteCount = 0;
			cipher.Reset();
		}
	}
}
