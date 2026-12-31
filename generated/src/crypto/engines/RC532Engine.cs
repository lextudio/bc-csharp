namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using RC5Parameters = Org.BouncyCastle.Crypto.Parameters.RC5Parameters;

/// <summary>
/// The specification for RC5 came from the <c>RC5 Encryption Algorithm</c>
/// publication in RSA CryptoBytes, Spring of 1995.
/// https://www.rsasecurity.com/rsalabs/cryptobytes.
/// </summary>
/// <remarks>This implementation has a word size of 32 bits.</remarks>
public partial class RC532Engine : IBlockCipher {
	/*
	 * the number of rounds to perform
	 */
	private int _noRounds;

	/*
	 * the expanded key array of size 2*(rounds + 1)
	 */
	private int[] _S;

	/*
	 * our "magic constants" for 32 32
	 *
	 * Pw = Odd((e-2) * 2^wordsize)
	 * Qw = Odd((o-2) * 2^wordsize)
	 *
	 * where e is the base of natural logarithms (2.718281828...)
	 * and o is the golden ratio (1.61803398...)
	 */
	private const int P32 = unchecked((int)0xb7e15163);

	private const int Q32 = unchecked((int)0x9e3779b9);

	private bool forEncryption;

	/// <summary>
	/// Create an instance of the RC5 encryption algorithm
	/// and set some defaults
	/// </summary>
	public RC532Engine() {
		_noRounds = 12;
		// the default
		_S = null;
	}

	public virtual string AlgorithmName {
		get {
			return "RC5-32";
		}
	}

	public virtual int GetBlockSize() {
		return 2 * 4;
	}

	/// <summary>initialise a RC5-32 cipher.</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		byte[] key;
		if (@params is RC5Parameters) {
			RC5Parameters p = (RC5Parameters)@params;
			_noRounds = p.Rounds;
			key = p.Key;
			SetKey(key);
		}
		else if (@params is KeyParameter) {
			KeyParameter p = (KeyParameter)@params;
			key = p.Key;
			SetKey(key);
		}
		else {
			throw new System.ArgumentException("invalid parameter passed to RC532 init - " + @params.GetType().GetName());
		}
		this.forEncryption = forEncryption;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, key.Length * 8, @params, Utils.GetPurpose(forEncryption)));
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		return (forEncryption) ? EncryptBlock(@in, inOff, @out, outOff) : DecryptBlock(@in, inOff, @out, outOff);
	}

	public virtual void Reset() {
	}

	/// <summary>Re-key the cipher.</summary>
	/// <param name="key">the key to be used</param>
	private void SetKey(byte[] key) {
		//
		// KEY EXPANSION:
		//
		// There are 3 phases to the key expansion.
		//
		// Phase 1:
		//   Copy the secret key K[0...b-1] into an array L[0..c-1] of
		//   c = ceil(b/u), where u = 32/8 in little-endian order.
		//   In other words, we fill up L using u consecutive key bytes
		//   of K. Any unfilled byte positions in L are zeroed. In the
		//   case that b = c = 0, set c = 1 and L[0] = 0.
		//
		int[] L = new int[(key.Length + (4 - 1)) / 4];
		for (int i = 0; i != key.Length; i++) {
			L[i / 4] += (key[i] & 0xff) << (8 * (i % 4));
		}
		//
		// Phase 2:
		//   Initialize S to a particular fixed pseudo-random bit pattern
		//   using an arithmetic progression modulo 2^wordsize determined
		//   by the magic numbers, Pw & Qw.
		//
		_S = new int[2 * (_noRounds + 1)];
		_S[0] = P32;
		for (int i = 1; i < _S.Length; i++) {
			_S[i] = (_S[i - 1] + Q32);
		}
		//
		// Phase 3:
		//   Mix in the user's secret key in 3 passes over the arrays S & L.
		//   The max of the arrays sizes is used as the loop control
		//
		int iter;
		if (L.Length > _S.Length) {
			iter = 3 * L.Length;
		}
		else {
			iter = 3 * _S.Length;
		}
		int A = 0;
		int B = 0;
		int i_1 = 0;
		int j = 0;
		for (int k = 0; k < iter; k++) {
			A = _S[i_1] = RotateLeft(_S[i_1] + A + B, 3);
			B = L[j] = RotateLeft(L[j] + A + B, A + B);
			i_1 = (i_1 + 1) % _S.Length;
			j = (j + 1) % L.Length;
		}
	}

	/// <summary>
	/// Encrypt the given block starting at the given offset and place
	/// the result in the provided buffer starting at the given offset.
	/// </summary>
	/// <param name="in">in byte buffer containing data to encrypt</param>
	/// <param name="inOff">offset into src buffer</param>
	/// <param name="out">out buffer where encrypted data is written</param>
	/// <param name="outOff">offset into out buffer</param>
	private int EncryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		int A = BytesToWord(@in, inOff) + _S[0];
		int B = BytesToWord(@in, inOff + 4) + _S[1];
		for (int i = 1; i <= _noRounds; i++) {
			A = RotateLeft(A ^ B, B) + _S[2 * i];
			B = RotateLeft(B ^ A, A) + _S[2 * i + 1];
		}
		WordToBytes(A, @out, outOff);
		WordToBytes(B, @out, outOff + 4);
		return 2 * 4;
	}

	private int DecryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		int A = BytesToWord(@in, inOff);
		int B = BytesToWord(@in, inOff + 4);
		for (int i = _noRounds; i >= 1; i--) {
			B = RotateRight(B - _S[2 * i + 1], A) ^ A;
			A = RotateRight(A - _S[2 * i], B) ^ B;
		}
		WordToBytes(A - _S[0], @out, outOff);
		WordToBytes(B - _S[1], @out, outOff + 4);
		return 2 * 4;
	}

	//////////////////////////////////////////////////////////////
	//
	// PRIVATE Helper Methods
	//
	//////////////////////////////////////////////////////////////
	/// <summary>
	/// Perform a left "spin" of the word. The rotation of the given
	/// word x is rotated left by y bits.
	/// Only the lg(32) low-order bits of y
	/// are used to determine the rotation amount. Here it is
	/// assumed that the wordsize used is a power of 2.
	/// </summary>
	/// <param name="x">word to rotate</param>
	/// <param name="y">number of bits to rotate % 32</param>
	private int RotateLeft(int x, int y) {
		return ((x << (y & (32 - 1))) | (x >>> (32 - (y & (32 - 1)))));
	}

	/// <summary>
	/// Perform a right "spin" of the word. The rotation of the given
	/// word x is rotated left by y bits.
	/// Only the lg(32) low-order bits of y
	/// are used to determine the rotation amount. Here it is
	/// assumed that the wordsize used is a power of 2.
	/// </summary>
	/// <param name="x">word to rotate</param>
	/// <param name="y">number of bits to rotate % 32</param>
	private int RotateRight(int x, int y) {
		return ((x >>> (y & (32 - 1))) | (x << (32 - (y & (32 - 1)))));
	}

	private int BytesToWord(byte[] src, int srcOff) {
		return (src[srcOff] & 0xff) | ((src[srcOff + 1] & 0xff) << 8) | ((src[srcOff + 2] & 0xff) << 16) | ((src[srcOff + 3] & 0xff) << 24);
	}

	private void WordToBytes(int word, byte[] dst, int dstOff) {
		dst[dstOff] = (byte)word;
		dst[dstOff + 1] = (byte)(word >> 8);
		dst[dstOff + 2] = (byte)(word >> 16);
		dst[dstOff + 3] = (byte)(word >> 24);
	}
}
