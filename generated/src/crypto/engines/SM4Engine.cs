namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>SM4 Block Cipher - SM4 is a 128 bit block cipher with a 128 bit key.</summary>
/// <remarks>
/// The implementation here is based on the document <see href="https://eprint.iacr.org/2008/329.pdf">https://eprint.iacr.org/2008/329.pdf</see>
///     by Whitfield Diffie and George Ledin, which is a translation of Prof. LU Shu-wang's original standard.
/// </remarks>
public partial class SM4Engine : IBlockCipher {
	private const int BLOCK_SIZE = 16;

	private static readonly byte[] Sbox = new byte[] { unchecked((byte)(0xd6)), unchecked((byte)(0x90)), unchecked((byte)(0xe9)), unchecked((byte)(0xfe)), unchecked((byte)(0xcc)), unchecked((byte)(0xe1)), unchecked((byte)(0x3d)), unchecked((byte)(0xb7)), unchecked((byte)(0x16)), unchecked((byte)(0xb6)), unchecked((byte)(0x14)), unchecked((byte)(0xc2)), unchecked((byte)(0x28)), unchecked((byte)(0xfb)), unchecked((byte)(0x2c)), unchecked((byte)(0x05)), unchecked((byte)(0x2b)), unchecked((byte)(0x67)), unchecked((byte)(0x9a)), unchecked((byte)(0x76)), unchecked((byte)(0x2a)), unchecked((byte)(0xbe)), unchecked((byte)(0x04)), unchecked((byte)(0xc3)), unchecked((byte)(0xaa)), unchecked((byte)(0x44)), unchecked((byte)(0x13)), unchecked((byte)(0x26)), unchecked((byte)(0x49)), unchecked((byte)(0x86)), unchecked((byte)(0x06)), unchecked((byte)(0x99)), unchecked((byte)(0x9c)), unchecked((byte)(0x42)), unchecked((byte)(0x50)), unchecked((byte)(0xf4)), unchecked((byte)(0x91)), unchecked((byte)(0xef)), unchecked((byte)(0x98)), unchecked((byte)(0x7a)), unchecked((byte)(0x33)), unchecked((byte)(0x54)), unchecked((byte)(0x0b)), unchecked((byte)(0x43)), unchecked((byte)(0xed)), unchecked((byte)(0xcf)), unchecked((byte)(0xac)), unchecked((byte)(0x62)), unchecked((byte)(0xe4)), unchecked((byte)(0xb3)), unchecked((byte)(0x1c)), unchecked((byte)(0xa9)), unchecked((byte)(0xc9)), unchecked((byte)(0x08)), unchecked((byte)(0xe8)), unchecked((byte)(0x95)), unchecked((byte)(0x80)), unchecked((byte)(0xdf)), unchecked((byte)(0x94)), unchecked((byte)(0xfa)), unchecked((byte)(0x75)), unchecked((byte)(0x8f)), unchecked((byte)(0x3f)), unchecked((byte)(0xa6)), unchecked((byte)(0x47)), unchecked((byte)(0x07)), unchecked((byte)(0xa7)), unchecked((byte)(0xfc)), unchecked((byte)(0xf3)), unchecked((byte)(0x73)), unchecked((byte)(0x17)), unchecked((byte)(0xba)), unchecked((byte)(0x83)), unchecked((byte)(0x59)), unchecked((byte)(0x3c)), unchecked((byte)(0x19)), unchecked((byte)(0xe6)), unchecked((byte)(0x85)), unchecked((byte)(0x4f)), unchecked((byte)(0xa8)), unchecked((byte)(0x68)), unchecked((byte)(0x6b)), unchecked((byte)(0x81)), unchecked((byte)(0xb2)), unchecked((byte)(0x71)), unchecked((byte)(0x64)), unchecked((byte)(0xda)), unchecked((byte)(0x8b)), unchecked((byte)(0xf8)), unchecked((byte)(0xeb)), unchecked((byte)(0x0f)), unchecked((byte)(0x4b)), unchecked((byte)(0x70)), unchecked((byte)(0x56)), unchecked((byte)(0x9d)), unchecked((byte)(0x35)), unchecked((byte)(0x1e)), unchecked((byte)(0x24)), unchecked((byte)(0x0e)), unchecked((byte)(0x5e)), unchecked((byte)(0x63)), unchecked((byte)(0x58)), unchecked((byte)(0xd1)), unchecked((byte)(0xa2)), unchecked((byte)(0x25)), unchecked((byte)(0x22)), unchecked((byte)(0x7c)), unchecked((byte)(0x3b)), unchecked((byte)(0x01)), unchecked((byte)(0x21)), unchecked((byte)(0x78)), unchecked((byte)(0x87)), unchecked((byte)(0xd4)), unchecked((byte)(0x00)), unchecked((byte)(0x46)), unchecked((byte)(0x57)), unchecked((byte)(0x9f)), unchecked((byte)(0xd3)), unchecked((byte)(0x27)), unchecked((byte)(0x52)), unchecked((byte)(0x4c)), unchecked((byte)(0x36)), unchecked((byte)(0x02)), unchecked((byte)(0xe7)), unchecked((byte)(0xa0)), unchecked((byte)(0xc4)), unchecked((byte)(0xc8)), unchecked((byte)(0x9e)), unchecked((byte)(0xea)), unchecked((byte)(0xbf)), unchecked((byte)(0x8a)), unchecked((byte)(0xd2)), unchecked((byte)(0x40)), unchecked((byte)(0xc7)), unchecked((byte)(0x38)), unchecked((byte)(0xb5)), unchecked((byte)(0xa3)), unchecked((byte)(0xf7)), unchecked((byte)(0xf2)), unchecked((byte)(0xce)), unchecked((byte)(0xf9)), unchecked((byte)(0x61)), unchecked((byte)(0x15)), unchecked((byte)(0xa1)), unchecked((byte)(0xe0)), unchecked((byte)(0xae)), unchecked((byte)(0x5d)), unchecked((byte)(0xa4)), unchecked((byte)(0x9b)), unchecked((byte)(0x34)), unchecked((byte)(0x1a)), unchecked((byte)(0x55)), unchecked((byte)(0xad)), unchecked((byte)(0x93)), unchecked((byte)(0x32)), unchecked((byte)(0x30)), unchecked((byte)(0xf5)), unchecked((byte)(0x8c)), unchecked((byte)(0xb1)), unchecked((byte)(0xe3)), unchecked((byte)(0x1d)), unchecked((byte)(0xf6)), unchecked((byte)(0xe2)), unchecked((byte)(0x2e)), unchecked((byte)(0x82)), unchecked((byte)(0x66)), unchecked((byte)(0xca)), unchecked((byte)(0x60)), unchecked((byte)(0xc0)), unchecked((byte)(0x29)), unchecked((byte)(0x23)), unchecked((byte)(0xab)), unchecked((byte)(0x0d)), unchecked((byte)(0x53)), unchecked((byte)(0x4e)), unchecked((byte)(0x6f)), unchecked((byte)(0xd5)), unchecked((byte)(0xdb)), unchecked((byte)(0x37)), unchecked((byte)(0x45)), unchecked((byte)(0xde)), unchecked((byte)(0xfd)), unchecked((byte)(0x8e)), unchecked((byte)(0x2f)), unchecked((byte)(0x03)), unchecked((byte)(0xff)), unchecked((byte)(0x6a)), unchecked((byte)(0x72)), unchecked((byte)(0x6d)), unchecked((byte)(0x6c)), unchecked((byte)(0x5b)), unchecked((byte)(0x51)), unchecked((byte)(0x8d)), unchecked((byte)(0x1b)), unchecked((byte)(0xaf)), unchecked((byte)(0x92)), unchecked((byte)(0xbb)), unchecked((byte)(0xdd)), unchecked((byte)(0xbc)), unchecked((byte)(0x7f)), unchecked((byte)(0x11)), unchecked((byte)(0xd9)), unchecked((byte)(0x5c)), unchecked((byte)(0x41)), unchecked((byte)(0x1f)), unchecked((byte)(0x10)), unchecked((byte)(0x5a)), unchecked((byte)(0xd8)), unchecked((byte)(0x0a)), unchecked((byte)(0xc1)), unchecked((byte)(0x31)), unchecked((byte)(0x88)), unchecked((byte)(0xa5)), unchecked((byte)(0xcd)), unchecked((byte)(0x7b)), unchecked((byte)(0xbd)), unchecked((byte)(0x2d)), unchecked((byte)(0x74)), unchecked((byte)(0xd0)), unchecked((byte)(0x12)), unchecked((byte)(0xb8)), unchecked((byte)(0xe5)), unchecked((byte)(0xb4)), unchecked((byte)(0xb0)), unchecked((byte)(0x89)), unchecked((byte)(0x69)), unchecked((byte)(0x97)), unchecked((byte)(0x4a)), unchecked((byte)(0x0c)), unchecked((byte)(0x96)), unchecked((byte)(0x77)), unchecked((byte)(0x7e)), unchecked((byte)(0x65)), unchecked((byte)(0xb9)), unchecked((byte)(0xf1)), unchecked((byte)(0x09)), unchecked((byte)(0xc5)), unchecked((byte)(0x6e)), unchecked((byte)(0xc6)), unchecked((byte)(0x84)), unchecked((byte)(0x18)), unchecked((byte)(0xf0)), unchecked((byte)(0x7d)), unchecked((byte)(0xec)), unchecked((byte)(0x3a)), unchecked((byte)(0xdc)), unchecked((byte)(0x4d)), unchecked((byte)(0x20)), unchecked((byte)(0x79)), unchecked((byte)(0xee)), unchecked((byte)(0x5f)), unchecked((byte)(0x3e)), unchecked((byte)(0xd7)), unchecked((byte)(0xcb)), unchecked((byte)(0x39)), unchecked((byte)(0x48)) };

	private static readonly int[] CK = new int[] { 0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269, 0x70777e85, unchecked((int)0x8c939aa1), unchecked((int)0xa8afb6bd), unchecked((int)0xc4cbd2d9), unchecked((int)0xe0e7eef5), unchecked((int)0xfc030a11), 0x181f262d, 0x343b4249, 0x50575e65, 0x6c737a81, unchecked((int)0x888f969d), unchecked((int)0xa4abb2b9), unchecked((int)0xc0c7ced5), unchecked((int)0xdce3eaf1), unchecked((int)0xf8ff060d), 0x141b2229, 0x30373e45, 0x4c535a61, 0x686f767d, unchecked((int)0x848b9299), unchecked((int)0xa0a7aeb5), unchecked((int)0xbcc3cad1), unchecked((int)0xd8dfe6ed), unchecked((int)0xf4fb0209), 0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279 };

	private static readonly int[] FK = new int[] { unchecked((int)0xa3b1bac6), 0x56aa3350, 0x677d9197, unchecked((int)0xb27022dc) };

	private readonly int[] X = new int[4];

	private int[] rk;

	private int RotateLeft(int x, int bits) {
		return (x << bits) | (x >>> -bits);
	}

	// non-linear substitution tau.
	private int Tau(int A) {
		int b0 = Sbox[(A >> 24) & 0xff] & 0xff;
		int b1 = Sbox[(A >> 16) & 0xff] & 0xff;
		int b2 = Sbox[(A >> 8) & 0xff] & 0xff;
		int b3 = Sbox[A & 0xff] & 0xff;
		return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
	}

	private int L_ap(int B) {
		return (B ^ (RotateLeft(B, 13)) ^ (RotateLeft(B, 23)));
	}

	private int T_ap(int Z) {
		return L_ap(Tau(Z));
	}

	// Key expansion
	private int[] ExpandKey(bool forEncryption, byte[] key) {
		int[] rk = new int[32];
		int[] MK = new int[4];
		MK[0] = Pack.BigEndianToInt(key, 0);
		MK[1] = Pack.BigEndianToInt(key, 4);
		MK[2] = Pack.BigEndianToInt(key, 8);
		MK[3] = Pack.BigEndianToInt(key, 12);
		int i;
		int[] K = new int[4];
		K[0] = MK[0] ^ FK[0];
		K[1] = MK[1] ^ FK[1];
		K[2] = MK[2] ^ FK[2];
		K[3] = MK[3] ^ FK[3];
		if (forEncryption) {
			rk[0] = K[0] ^ T_ap(K[1] ^ K[2] ^ K[3] ^ CK[0]);
			rk[1] = K[1] ^ T_ap(K[2] ^ K[3] ^ rk[0] ^ CK[1]);
			rk[2] = K[2] ^ T_ap(K[3] ^ rk[0] ^ rk[1] ^ CK[2]);
			rk[3] = K[3] ^ T_ap(rk[0] ^ rk[1] ^ rk[2] ^ CK[3]);
			for (i = 4; i < 32; i++) {
				rk[i] = rk[i - 4] ^ T_ap(rk[i - 3] ^ rk[i - 2] ^ rk[i - 1] ^ CK[i]);
			}
		}
		else {
			rk[31] = K[0] ^ T_ap(K[1] ^ K[2] ^ K[3] ^ CK[0]);
			rk[30] = K[1] ^ T_ap(K[2] ^ K[3] ^ rk[31] ^ CK[1]);
			rk[29] = K[2] ^ T_ap(K[3] ^ rk[31] ^ rk[30] ^ CK[2]);
			rk[28] = K[3] ^ T_ap(rk[31] ^ rk[30] ^ rk[29] ^ CK[3]);
			for (i = 27; i >= 0; i--) {
				rk[i] = rk[i + 4] ^ T_ap(rk[i + 3] ^ rk[i + 2] ^ rk[i + 1] ^ CK[31 - i]);
			}
		}
		return rk;
	}

	// Linear substitution L
	private int L(int B) {
		int C;
		C = (B ^ (RotateLeft(B, 2)) ^ (RotateLeft(B, 10)) ^ (RotateLeft(B, 18)) ^ (RotateLeft(B, 24)));
		return C;
	}

	// Mixer-substitution T
	private int T(int Z) {
		return L(Tau(Z));
	}

	// The round functions
	private int F0(int[] X, int rk) {
		return (X[0] ^ T(X[1] ^ X[2] ^ X[3] ^ rk));
	}

	private int F1(int[] X, int rk) {
		return (X[1] ^ T(X[2] ^ X[3] ^ X[0] ^ rk));
	}

	private int F2(int[] X, int rk) {
		return (X[2] ^ T(X[3] ^ X[0] ^ X[1] ^ rk));
	}

	private int F3(int[] X, int rk) {
		return (X[3] ^ T(X[0] ^ X[1] ^ X[2] ^ rk));
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (@params is KeyParameter) {
			byte[] key = ((KeyParameter)@params).Key;
			if (key.Length != 16) {
				throw new System.ArgumentException("SM4 requires a 128 bit key");
			}
			rk = ExpandKey(forEncryption, key);
		}
		else {
			throw new System.ArgumentException("invalid parameter passed to SM4 init - " + @params.GetType().GetName());
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 128, @params, Utils.GetPurpose(forEncryption)));
	}

	public virtual string AlgorithmName {
		get {
			return "SM4";
		}
	}

	public virtual int GetBlockSize() {
		return BLOCK_SIZE;
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (rk == null) {
			throw new System.InvalidOperationException("SM4 not initialised");
		}
		if ((inOff + BLOCK_SIZE) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + BLOCK_SIZE) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		X[0] = Pack.BigEndianToInt(@in, inOff);
		X[1] = Pack.BigEndianToInt(@in, inOff + 4);
		X[2] = Pack.BigEndianToInt(@in, inOff + 8);
		X[3] = Pack.BigEndianToInt(@in, inOff + 12);
		int i;
		for (i = 0; i < 32; i += 4) {
			X[0] = F0(X, rk[i]);
			X[1] = F1(X, rk[i + 1]);
			X[2] = F2(X, rk[i + 2]);
			X[3] = F3(X, rk[i + 3]);
		}
		Pack.IntToBigEndian(X[3], @out, outOff);
		Pack.IntToBigEndian(X[2], @out, outOff + 4);
		Pack.IntToBigEndian(X[1], @out, outOff + 8);
		Pack.IntToBigEndian(X[0], @out, outOff + 12);
		return BLOCK_SIZE;
	}

	public virtual void Reset() {
	}
}
