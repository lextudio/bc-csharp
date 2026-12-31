namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/// <summary>A class that provides a basic International Data Encryption Algorithm (IDEA) engine.</summary>
/// <remarks>
/// <para>
/// This implementation is based on the "HOWTO: INTERNATIONAL DATA ENCRYPTION ALGORITHM"
/// implementation summary by Fauzan Mirza (F.U.Mirza@sheffield.ac.uk). (barring 1 typo at the
/// end of the mulinv function!).
/// </para><para>
/// It can be found at ftp://ftp.funet.fi/pub/crypt/cryptography/symmetric/idea/
/// </para><para>
/// Note: This algorithm was patented in the USA, Japan and Europe. These patents expired in 2011/2012.</para>
/// </remarks>
public partial class IdeaEngine : IBlockCipher {
	protected const int BLOCK_SIZE = 8;

	private int[] workingKey = null;

	private bool forEncryption;

	/// <summary>standard constructor.</summary>
	public IdeaEngine() {
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, 128));
	}

	/// <summary>initialise an IDEA cipher.</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (@params is KeyParameter) {
			byte[] key = ((KeyParameter)@params).Key;
			workingKey = GenerateWorkingKey(forEncryption, key);
			this.forEncryption = forEncryption;
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, key.Length * 8, @params, Utils.GetPurpose(forEncryption)));
			return;
		}
		throw new System.ArgumentException("invalid parameter passed to IDEA init - " + @params.GetType().GetName());
	}

	public virtual string AlgorithmName {
		get {
			return "IDEA";
		}
	}

	public virtual int GetBlockSize() {
		return BLOCK_SIZE;
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (workingKey == null) {
			throw new System.InvalidOperationException("IDEA engine not initialised");
		}
		if ((inOff + BLOCK_SIZE) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + BLOCK_SIZE) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		IdeaFunc(workingKey, @in, inOff, @out, outOff);
		return BLOCK_SIZE;
	}

	public virtual void Reset() {
	}

	private const int MASK = 0xffff;

	private const int BASE = 0x10001;

	private int BytesToWord(byte[] @in, int inOff) {
		return (((sbyte)@in[inOff] << 8) & 0xff00) + (@in[inOff + 1] & 0xff);
	}

	private void WordToBytes(int word, byte[] @out, int outOff) {
		@out[outOff] = (byte)(word >>> 8);
		@out[outOff + 1] = (byte)word;
	}

	/// <summary>
	/// return x = x * y where the multiplication is done modulo
	/// 65537 (0x10001) (as defined in the IDEA specification) and
	/// a zero input is taken to be 65536 (0x10000).
	/// </summary>
	/// <param name="x">the x value</param>
	/// <param name="y">the y value</param>
	/// <returns>x = x * y</returns>
	private int Mul(int x, int y) {
		if (x == 0) {
			x = (BASE - y);
		}
		else if (y == 0) {
			x = (BASE - x);
		}
		else {
			int p = x * y;
			y = p & MASK;
			x = p >>> 16;
			x = y - x + ((y < x) ? 1 : 0);
		}
		return x & MASK;
	}

	private void IdeaFunc(int[] workingKey, byte[] @in, int inOff, byte[] @out, int outOff) {
		int x0;
		int x1;
		int x2;
		int x3;
		int t0;
		int t1;
		int keyOff = 0;
		x0 = BytesToWord(@in, inOff);
		x1 = BytesToWord(@in, inOff + 2);
		x2 = BytesToWord(@in, inOff + 4);
		x3 = BytesToWord(@in, inOff + 6);
		for (int round = 0; round < 8; round++) {
			x0 = Mul(x0, workingKey[keyOff++]);
			x1 += workingKey[keyOff++];
			x1 &= MASK;
			x2 += workingKey[keyOff++];
			x2 &= MASK;
			x3 = Mul(x3, workingKey[keyOff++]);
			t0 = x1;
			t1 = x2;
			x2 ^= x0;
			x1 ^= x3;
			x2 = Mul(x2, workingKey[keyOff++]);
			x1 += x2;
			x1 &= MASK;
			x1 = Mul(x1, workingKey[keyOff++]);
			x2 += x1;
			x2 &= MASK;
			x0 ^= x1;
			x3 ^= x2;
			x1 ^= t1;
			x2 ^= t0;
		}
		WordToBytes(Mul(x0, workingKey[keyOff++]), @out, outOff);
		WordToBytes(x2 + workingKey[keyOff++], @out, outOff + 2);
		/* NB: Order */
		WordToBytes(x1 + workingKey[keyOff++], @out, outOff + 4);
		WordToBytes(Mul(x3, workingKey[keyOff]), @out, outOff + 6);
	}

	/// <summary>
	/// The following function is used to expand the user key to the encryption
	/// subkey. The first 16 bytes are the user key, and the rest of the subkey
	/// is calculated by rotating the previous 16 bytes by 25 bits to the left,
	/// and so on until the subkey is completed.
	/// </summary>
	private int[] ExpandKey(byte[] uKey) {
		int[] key = new int[52];
		if (uKey.Length < 16) {
			byte[] tmp = new byte[16];
			JavaSystem.Arraycopy(uKey, 0, tmp, tmp.Length - uKey.Length, uKey.Length);
			uKey = tmp;
		}
		for (int i = 0; i < 8; i++) {
			key[i] = BytesToWord(uKey, i * 2);
		}
		for (int i = 8; i < 52; i++) {
			if ((i & 7) < 6) {
				key[i] = ((key[i - 7] & 127) << 9 | key[i - 6] >> 7) & MASK;
			}
			else if ((i & 7) == 6) {
				key[i] = ((key[i - 7] & 127) << 9 | key[i - 14] >> 7) & MASK;
			}
			else {
				key[i] = ((key[i - 15] & 127) << 9 | key[i - 14] >> 7) & MASK;
			}
		}
		return key;
	}

	/// <summary>
	/// This function computes multiplicative inverse using Euclid's Greatest
	/// Common Divisor algorithm. Zero and one are self inverse.
	/// </summary>
	/// <remarks>i.e. x * mulInv(x) == 1 (modulo BASE)</remarks>
	private int MulInv(int x) {
		int t0;
		int t1;
		int q;
		int y;
		if (x < 2) {
			return x;
		}
		t0 = 1;
		t1 = BASE / x;
		y = BASE % x;
		while (y != 1) {
			q = x / y;
			x = x % y;
			t0 = (t0 + (t1 * q)) & MASK;
			if (x == 1) {
				return t0;
			}
			q = y / x;
			y = y % x;
			t1 = (t1 + (t0 * q)) & MASK;
		}
		return (1 - t1) & MASK;
	}

	/// <summary>Return the additive inverse of x.</summary>
	/// <remarks>i.e. x + addInv(x) == 0</remarks>
	internal virtual int AddInv(int x) {
		return (0 - x) & MASK;
	}

	/// <summary>
	/// The function to invert the encryption subkey to the decryption subkey.
	/// It also involves the multiplicative inverse and the additive inverse functions.
	/// </summary>
	private int[] InvertKey(int[] inKey) {
		int t1;
		int t2;
		int t3;
		int t4;
		int p = 52;
		/* We work backwards */
		int[] key = new int[52];
		int inOff = 0;
		t1 = MulInv(inKey[inOff++]);
		t2 = AddInv(inKey[inOff++]);
		t3 = AddInv(inKey[inOff++]);
		t4 = MulInv(inKey[inOff++]);
		key[--p] = t4;
		key[--p] = t3;
		key[--p] = t2;
		key[--p] = t1;
		for (int round = 1; round < 8; round++) {
			t1 = inKey[inOff++];
			t2 = inKey[inOff++];
			key[--p] = t2;
			key[--p] = t1;
			t1 = MulInv(inKey[inOff++]);
			t2 = AddInv(inKey[inOff++]);
			t3 = AddInv(inKey[inOff++]);
			t4 = MulInv(inKey[inOff++]);
			key[--p] = t4;
			key[--p] = t2;
			/* NB: Order */
			key[--p] = t3;
			key[--p] = t1;
		}
		t1 = inKey[inOff++];
		t2 = inKey[inOff++];
		key[--p] = t2;
		key[--p] = t1;
		t1 = MulInv(inKey[inOff++]);
		t2 = AddInv(inKey[inOff++]);
		t3 = AddInv(inKey[inOff++]);
		t4 = MulInv(inKey[inOff]);
		key[--p] = t4;
		key[--p] = t3;
		key[--p] = t2;
		key[--p] = t1;
		return key;
	}

	private int[] GenerateWorkingKey(bool forEncryption, byte[] userKey) {
		if (forEncryption) {
			return ExpandKey(userKey);
		}
		else {
			return InvertKey(ExpandKey(userKey));
		}
	}
}
