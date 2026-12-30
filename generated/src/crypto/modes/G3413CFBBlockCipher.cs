namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/*
 * An implementation of the CFB mode for GOST 3412 2015 cipher.
 * See  <a href="https://www.tc26.ru/standard/gost/GOST_R_3413-2015.pdf">GOST R 3413 2015</a>
 */
public partial class G3413cfbBlockCipher : StreamBlockCipher {
	private readonly int s;

	private int m;

	private int blockSize;

	private byte[] R;

	private byte[] R_init;

	private IBlockCipher cipher;

	private bool forEncryption;

	private bool initialized = false;

	private byte[] gamma;

	private byte[] inBuf;

	private int byteCount;

	/*
	 * Base constructor.
	 *
	 * @param cipher base cipher
	 */
	public G3413cfbBlockCipher(IBlockCipher cipher) : this(cipher, cipher.GetBlockSize() * 8) {
	}

	/*
	 * Base constructor with specific block size.
	 *
	 * @param cipher base cipher
	 * @param bitBlockSize basic unit (defined as s)
	 */
	public G3413cfbBlockCipher(IBlockCipher cipher, int bitBlockSize) : base(cipher) {
		if (bitBlockSize < 0 || bitBlockSize > cipher.GetBlockSize() * 8) {
			throw new System.ArgumentException("Parameter bitBlockSize must be in range 0 < bitBlockSize <= " + cipher.GetBlockSize() * 8);
		}
		this.blockSize = cipher.GetBlockSize();
		this.cipher = cipher;
		this.s = bitBlockSize / 8;
		inBuf = new byte[GetBlockSize()];
	}

	/*
	 * Initialise the cipher and initialisation vector R.
	 * If an IV isn't passed as part of the parameter, the IV will be all zeros.
	 * An IV which is too short is handled in FIPS compliant fashion.
	 * R_init = IV, and R1 = R_init
	 *
	 * @param forEncryption ignored because encryption and decryption are same
	 * @param params        the key and other data required by the cipher.
	 * @throws IllegalArgumentException
	 */
	public override void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParam = (ParametersWithIV)@params;
			byte[] iv = ivParam.GetIV();
			if (iv.Length < blockSize) {
				throw new System.ArgumentException("Parameter m must blockSize <= m");
			}
			m = iv.Length;
			InitArrays();
			R_init = Arrays.Clone(iv);
			JavaSystem.Arraycopy(R_init, 0, R, 0, R_init.Length);
			// if null it's an IV changed only.
			if (ivParam.Parameters != null) {
				cipher.Init(true, ivParam.Parameters);
			}
		}
		else {
			SetupDefaultParams();
			InitArrays();
			JavaSystem.Arraycopy(R_init, 0, R, 0, R_init.Length);
			// if it's null, key is to be reused.
			if (@params != null) {
				cipher.Init(true, @params);
			}
		}
		initialized = true;
	}

	/*
	 * allocate memory for R and R_init arrays
	 */
	private void InitArrays() {
		R = new byte[m];
		R_init = new byte[m];
	}

	/*
	 * this method sets default values to <b>s</b> and <b>m</b> parameters:<br>
	 * s = <b>blockSize</b>; <br>
	 * m = <b>2 * blockSize</b>
	 */
	private void SetupDefaultParams() {
		this.m = 2 * blockSize;
	}

	public override string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/CFB" + (blockSize * 8);
		}
	}

	public override int GetBlockSize() {
		return s;
	}

	public override int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		this.ProcessBytes(@in, inOff, GetBlockSize(), @out, outOff);
		return GetBlockSize();
	}

	protected internal override byte CalculateByte(byte @in) {
		if (byteCount == 0) {
			gamma = CreateGamma();
		}
		byte rv = (byte)((sbyte)gamma[byteCount] ^ (sbyte)@in);
		inBuf[byteCount++] = (forEncryption) ? rv : @in;
		if (byteCount == GetBlockSize()) {
			byteCount = 0;
			GenerateR(inBuf);
		}
		return rv;
	}

	/*
	 * creating gamma value
	 *
	 * @return gamma
	 */
	internal virtual byte[] CreateGamma() {
		byte[] msb = Gost3413CipherUtil.MSB(R, blockSize);
		byte[] encryptedMsb = new byte[msb.Length];
		cipher.ProcessBlock(msb, 0, encryptedMsb, 0);
		return Gost3413CipherUtil.MSB(encryptedMsb, s);
	}

	/*
	 * generate new R value
	 *
	 * @param C processed block
	 */
	internal virtual void GenerateR(byte[] C) {
		byte[] buf = Gost3413CipherUtil.LSB(R, m - s);
		JavaSystem.Arraycopy(buf, 0, R, 0, buf.Length);
		JavaSystem.Arraycopy(C, 0, R, buf.Length, m - buf.Length);
	}

	/*
	 * copy R_init into R and reset the underlying
	 * cipher.
	 */
	public override void Reset() {
		byteCount = 0;
		Arrays.Clear(inBuf);
		Arrays.Clear(gamma);
		if (initialized) {
			JavaSystem.Arraycopy(R_init, 0, R, 0, R_init.Length);
			cipher.Reset();
		}
	}
}
