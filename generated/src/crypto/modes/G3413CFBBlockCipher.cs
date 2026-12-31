namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/// <summary>
/// An implementation of the CFB mode for GOST 3412 2015 cipher.
/// See  <see href="https://www.tc26.ru/standard/gost/GOST_R_3413-2015.pdf">GOST R 3413 2015</see>
/// </summary>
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

	/// <summary>Base constructor.</summary>
	/// <param name="cipher">base cipher</param>
	public G3413cfbBlockCipher(IBlockCipher cipher) : this(cipher, cipher.GetBlockSize() * 8) {
	}

	/// <summary>Base constructor with specific block size.</summary>
	/// <param name="cipher">base cipher</param>
	/// <param name="bitBlockSize">basic unit (defined as s)</param>
	public G3413cfbBlockCipher(IBlockCipher cipher, int bitBlockSize) : base(cipher) {
		if (bitBlockSize < 0 || bitBlockSize > cipher.GetBlockSize() * 8) {
			throw new System.ArgumentException("Parameter bitBlockSize must be in range 0 < bitBlockSize <= " + cipher.GetBlockSize() * 8);
		}
		this.blockSize = cipher.GetBlockSize();
		this.cipher = cipher;
		this.s = bitBlockSize / 8;
		inBuf = new byte[GetBlockSize()];
	}

	/// <summary>
	/// Initialise the cipher and initialisation vector R.
	/// If an IV isn't passed as part of the parameter, the IV will be all zeros.
	/// An IV which is too short is handled in FIPS compliant fashion.
	/// R_init = IV, and R1 = R_init
	/// </summary>
	/// <param name="forEncryption">ignored because encryption and decryption are same</param>
	/// <param name="params">the key and other data required by the cipher.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c></remarks>
	public override void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParam = (ParametersWithIV)@params;
			byte[] iv = ivParam.IV;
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

	/// <summary>allocate memory for R and R_init arrays</summary>
	private void InitArrays() {
		R = new byte[m];
		R_init = new byte[m];
	}

	/// <summary>
	/// this method sets default values to s and m parameters:
	/// s = blockSize;
	/// m = 2 * blockSize
	/// </summary>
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

	/// <summary>creating gamma value</summary>
	/// <returns>gamma</returns>
	internal virtual byte[] CreateGamma() {
		byte[] msb = Gost3413CipherUtil.MSB(R, blockSize);
		byte[] encryptedMsb = new byte[msb.Length];
		cipher.ProcessBlock(msb, 0, encryptedMsb, 0);
		return Gost3413CipherUtil.MSB(encryptedMsb, s);
	}

	/// <summary>generate new R value</summary>
	/// <param name="C">processed block</param>
	internal virtual void GenerateR(byte[] C) {
		byte[] buf = Gost3413CipherUtil.LSB(R, m - s);
		JavaSystem.Arraycopy(buf, 0, R, 0, buf.Length);
		JavaSystem.Arraycopy(C, 0, R, buf.Length, m - buf.Length);
	}

	/// <summary>
	/// copy R_init into R and reset the underlying
	/// cipher.
	/// </summary>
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
