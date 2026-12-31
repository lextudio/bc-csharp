namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using Integers = Org.BouncyCastle.Utilities.Integers;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>A Noekeon engine, using direct-key mode.</summary>
public partial class NoekeonEngine : IBlockCipher {
	// Block and key size, as well as the amount of rounds.
	private const int SIZE = 16;

	// Used in decryption
	private static readonly byte[] roundConstants = new byte[] { unchecked((byte)(0x80)), 0x1b, 0x36, 0x6c, unchecked((byte)(0xd8)), unchecked((byte)(0xab)), 0x4d, unchecked((byte)(0x9a)), 0x2f, 0x5e, unchecked((byte)(0xbc)), 0x63, unchecked((byte)(0xc6)), unchecked((byte)(0x97)), 0x35, 0x6a, unchecked((byte)(0xd4)) };

	private readonly int[] k = new int[4];

	private bool _initialised;

	private bool _forEncryption;

	/// <summary>Create an instance of the Noekeon encryption algorithm and set some defaults</summary>
	public NoekeonEngine() {
		_initialised = false;
	}

	public virtual string AlgorithmName {
		get {
			return "Noekeon";
		}
	}

	public virtual int GetBlockSize() {
		return SIZE;
	}

	/// <summary>initialise</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the params argument is inappropriate.</remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (!(@params is KeyParameter)) {
			throw new System.ArgumentException("invalid parameter passed to Noekeon init - " + @params.GetType().GetName());
		}
		KeyParameter p = (KeyParameter)@params;
		byte[] key = p.Key;
		if (key.Length != 16) {
			throw new System.ArgumentException("Key length not 128 bits.");
		}
		Pack.BigEndianToInt(key, 0, k, 0, 4);
		if (!forEncryption) {
			// theta(k, new int[]{ 0x00, 0x00, 0x00, 0x00 });
			{
				int a0 = k[0];
				int a1 = k[1];
				int a2 = k[2];
				int a3 = k[3];
				int t02 = a0 ^ a2;
				t02 ^= Integers.RotateLeft(t02, 8) ^ Integers.RotateLeft(t02, 24);
				int t13 = a1 ^ a3;
				t13 ^= Integers.RotateLeft(t13, 8) ^ Integers.RotateLeft(t13, 24);
				a0 ^= t13;
				a1 ^= t02;
				a2 ^= t13;
				a3 ^= t02;
				k[0] = a0;
				k[1] = a1;
				k[2] = a2;
				k[3] = a3;
			}
		}
		this._forEncryption = forEncryption;
		this._initialised = true;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 128, @params, Utils.GetPurpose(forEncryption)));
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (!_initialised) {
			throw new System.InvalidOperationException(AlgorithmName + " not initialised");
		}
		if (inOff > @in.Length - SIZE) {
			throw new DataLengthException("input buffer too short");
		}
		if (outOff > @out.Length - SIZE) {
			throw new OutputLengthException("output buffer too short");
		}
		return _forEncryption ? EncryptBlock(@in, inOff, @out, outOff) : DecryptBlock(@in, inOff, @out, outOff);
	}

	public virtual void Reset() {
	}

	private int EncryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		int a0 = Pack.BigEndianToInt(@in, inOff);
		int a1 = Pack.BigEndianToInt(@in, inOff + 4);
		int a2 = Pack.BigEndianToInt(@in, inOff + 8);
		int a3 = Pack.BigEndianToInt(@in, inOff + 12);
		int k0 = k[0];
		int k1 = k[1];
		int k2 = k[2];
		int k3 = k[3];
		int round = 0;
		for (; ; ) {
			a0 ^= roundConstants[round] & 0xFF;
			// theta(a, k);
			{
				int t02 = a0 ^ a2;
				t02 ^= Integers.RotateLeft(t02, 8) ^ Integers.RotateLeft(t02, 24);
				a0 ^= k0;
				a1 ^= k1;
				a2 ^= k2;
				a3 ^= k3;
				int t13 = a1 ^ a3;
				t13 ^= Integers.RotateLeft(t13, 8) ^ Integers.RotateLeft(t13, 24);
				a0 ^= t13;
				a1 ^= t02;
				a2 ^= t13;
				a3 ^= t02;
			}
			if (++round > SIZE) {
				break;
			}
			// pi1(a);
			{
				a1 = Integers.RotateLeft(a1, 1);
				a2 = Integers.RotateLeft(a2, 5);
				a3 = Integers.RotateLeft(a3, 2);
			}
			// gamma(a);
			{
				int t = a3;
				a1 ^= a3 | a2;
				a3 = a0 ^ (a2 & ~a1);
				a2 = t ^ ~a1 ^ a2 ^ a3;
				a1 ^= a3 | a2;
				a0 = t ^ (a2 & a1);
			}
			// pi2(a);
			{
				a1 = Integers.RotateLeft(a1, 31);
				a2 = Integers.RotateLeft(a2, 27);
				a3 = Integers.RotateLeft(a3, 30);
			}
		}
		Pack.IntToBigEndian(a0, @out, outOff);
		Pack.IntToBigEndian(a1, @out, outOff + 4);
		Pack.IntToBigEndian(a2, @out, outOff + 8);
		Pack.IntToBigEndian(a3, @out, outOff + 12);
		return SIZE;
	}

	private int DecryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		int a0 = Pack.BigEndianToInt(@in, inOff);
		int a1 = Pack.BigEndianToInt(@in, inOff + 4);
		int a2 = Pack.BigEndianToInt(@in, inOff + 8);
		int a3 = Pack.BigEndianToInt(@in, inOff + 12);
		int k0 = k[0];
		int k1 = k[1];
		int k2 = k[2];
		int k3 = k[3];
		int round = SIZE;
		for (; ; ) {
			// theta(a, k);
			{
				int t02 = a0 ^ a2;
				t02 ^= Integers.RotateLeft(t02, 8) ^ Integers.RotateLeft(t02, 24);
				a0 ^= k0;
				a1 ^= k1;
				a2 ^= k2;
				a3 ^= k3;
				int t13 = a1 ^ a3;
				t13 ^= Integers.RotateLeft(t13, 8) ^ Integers.RotateLeft(t13, 24);
				a0 ^= t13;
				a1 ^= t02;
				a2 ^= t13;
				a3 ^= t02;
			}
			a0 ^= roundConstants[round] & 0xFF;
			if (--round < 0) {
				break;
			}
			// pi1(a);
			{
				a1 = Integers.RotateLeft(a1, 1);
				a2 = Integers.RotateLeft(a2, 5);
				a3 = Integers.RotateLeft(a3, 2);
			}
			// gamma(a);
			{
				int t = a3;
				a1 ^= a3 | a2;
				a3 = a0 ^ (a2 & ~a1);
				a2 = t ^ ~a1 ^ a2 ^ a3;
				a1 ^= a3 | a2;
				a0 = t ^ (a2 & a1);
			}
			// pi2(a);
			{
				a1 = Integers.RotateLeft(a1, 31);
				a2 = Integers.RotateLeft(a2, 27);
				a3 = Integers.RotateLeft(a3, 30);
			}
		}
		Pack.IntToBigEndian(a0, @out, outOff);
		Pack.IntToBigEndian(a1, @out, outOff + 4);
		Pack.IntToBigEndian(a2, @out, outOff + 8);
		Pack.IntToBigEndian(a3, @out, outOff + 12);
		return SIZE;
	}
}
