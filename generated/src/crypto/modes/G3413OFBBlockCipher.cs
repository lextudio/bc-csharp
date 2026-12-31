namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/// <summary>
/// An implementation of the OFB mode for GOST 3412 2015 cipher.
/// See  <see href="https://www.tc26.ru/standard/gost/GOST_R_3413-2015.pdf">GOST R 3413 2015</see>
/// </summary>
public partial class G3413ofbBlockCipher : StreamBlockCipher {
	//    private int s;
	private int m;

	private int blockSize;

	private byte[] R;

	private byte[] R_init;

	private byte[] Y;

	private IBlockCipher cipher;

	private int byteCount;

	private bool initialized = false;

	/// <param name="cipher">base cipher</param>
	public G3413ofbBlockCipher(IBlockCipher cipher) : base(cipher) {
		this.blockSize = cipher.GetBlockSize();
		this.cipher = cipher;
		Y = new byte[blockSize];
	}

	public override void Init(bool forEncryption, ICipherParameters @params) {
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParam = (ParametersWithIV)@params;
			byte[] iv = ivParam.IV;
			if (iv.Length < blockSize) {
				throw new System.ArgumentException("Parameter m must blockSize <= m");
			}
			this.m = iv.Length;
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
			return cipher.AlgorithmName + "/OFB";
		}
	}

	public override int GetBlockSize() {
		return blockSize;
	}

	public override int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		ProcessBytes(@in, inOff, blockSize, @out, outOff);
		return blockSize;
	}

	protected internal override byte CalculateByte(byte @in) {
		if (byteCount == 0) {
			GenerateY();
		}
		byte rv = (byte)((sbyte)Y[byteCount] ^ (sbyte)@in);
		byteCount++;
		if (byteCount == GetBlockSize()) {
			byteCount = 0;
			GenerateR();
		}
		return rv;
	}

	/// <summary>generate new Y value</summary>
	private void GenerateY() {
		byte[] msb = Gost3413CipherUtil.MSB(R, blockSize);
		cipher.ProcessBlock(msb, 0, Y, 0);
	}

	/// <summary>generate new R value</summary>
	private void GenerateR() {
		byte[] buf = Gost3413CipherUtil.LSB(R, m - blockSize);
		JavaSystem.Arraycopy(buf, 0, R, 0, buf.Length);
		JavaSystem.Arraycopy(Y, 0, R, buf.Length, m - buf.Length);
	}

	public override void Reset() {
		if (initialized) {
			JavaSystem.Arraycopy(R_init, 0, R, 0, R_init.Length);
			Arrays.Clear(Y);
			byteCount = 0;
			cipher.Reset();
		}
	}
}
