namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// An implementation of the CBC mode for GOST 3412 2015 cipher.
/// See  <see href="https://www.tc26.ru/standard/gost/GOST_R_3413-2015.pdf">GOST R 3413 2015</see>
/// </summary>
public partial class G3413cbcBlockCipher : IBlockCipher {
	private int m;

	private int blockSize;

	private byte[] R;

	private byte[] R_init;

	private IBlockCipher cipher;

	private bool initialized = false;

	private bool forEncryption;

	/// <param name="cipher">base cipher</param>
	public G3413cbcBlockCipher(IBlockCipher cipher) {
		this.blockSize = cipher.GetBlockSize();
		this.cipher = cipher;
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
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
				cipher.Init(forEncryption, ivParam.Parameters);
			}
		}
		else {
			SetupDefaultParams();
			InitArrays();
			JavaSystem.Arraycopy(R_init, 0, R, 0, R_init.Length);
			// if it's null, key is to be reused.
			if (@params != null) {
				cipher.Init(forEncryption, @params);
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
	/// this method sets default values to m parameter:
	/// m = blockSize
	/// </summary>
	private void SetupDefaultParams() {
		this.m = blockSize;
	}

	public virtual string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/CBC";
		}
	}

	public virtual int GetBlockSize() {
		return blockSize;
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		return (forEncryption) ? Encrypt(@in, inOff, @out, outOff) : Decrypt(@in, inOff, @out, outOff);
	}

	private int Encrypt(byte[] @in, int inOff, byte[] @out, int outOff) {
		byte[] msb = Gost3413CipherUtil.MSB(R, blockSize);
		byte[] input = Gost3413CipherUtil.CopyFromInput(@in, blockSize, inOff);
		byte[] sum = Gost3413CipherUtil.Sum(input, msb);
		byte[] c = new byte[sum.Length];
		cipher.ProcessBlock(sum, 0, c, 0);
		JavaSystem.Arraycopy(c, 0, @out, outOff, c.Length);
		if (@out.Length > (outOff + sum.Length)) {
			GenerateR(c);
		}
		return c.Length;
	}

	private int Decrypt(byte[] @in, int inOff, byte[] @out, int outOff) {
		byte[] msb = Gost3413CipherUtil.MSB(R, blockSize);
		byte[] input = Gost3413CipherUtil.CopyFromInput(@in, blockSize, inOff);
		byte[] c = new byte[input.Length];
		cipher.ProcessBlock(input, 0, c, 0);
		byte[] sum = Gost3413CipherUtil.Sum(c, msb);
		JavaSystem.Arraycopy(sum, 0, @out, outOff, sum.Length);
		if (@out.Length > (outOff + sum.Length)) {
			GenerateR(input);
		}
		return sum.Length;
	}

	/// <summary>generate new R value</summary>
	/// <param name="C">processed block</param>
	private void GenerateR(byte[] C) {
		byte[] buf = Gost3413CipherUtil.LSB(R, m - blockSize);
		JavaSystem.Arraycopy(buf, 0, R, 0, buf.Length);
		JavaSystem.Arraycopy(C, 0, R, buf.Length, m - buf.Length);
	}

	public virtual void Reset() {
		if (initialized) {
			JavaSystem.Arraycopy(R_init, 0, R, 0, R_init.Length);
			cipher.Reset();
		}
	}
}
