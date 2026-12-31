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

/// <summary>
/// A class that provides Twofish encryption operations.
///
/// This Java implementation is based on the Java reference
/// implementation provided by Bruce Schneier and developed
/// by Raif S. Naffah.
/// </summary>
public sealed partial class TwofishEngine : IBlockCipher {
	private static readonly byte[][] P = new byte[][] { new byte[] { unchecked((byte)(0xA9)), unchecked((byte)(0x67)), unchecked((byte)(0xB3)), unchecked((byte)(0xE8)), unchecked((byte)(0x04)), unchecked((byte)(0xFD)), unchecked((byte)(0xA3)), unchecked((byte)(0x76)), unchecked((byte)(0x9A)), unchecked((byte)(0x92)), unchecked((byte)(0x80)), unchecked((byte)(0x78)), unchecked((byte)(0xE4)), unchecked((byte)(0xDD)), unchecked((byte)(0xD1)), unchecked((byte)(0x38)), unchecked((byte)(0x0D)), unchecked((byte)(0xC6)), unchecked((byte)(0x35)), unchecked((byte)(0x98)), unchecked((byte)(0x18)), unchecked((byte)(0xF7)), unchecked((byte)(0xEC)), unchecked((byte)(0x6C)), unchecked((byte)(0x43)), unchecked((byte)(0x75)), unchecked((byte)(0x37)), unchecked((byte)(0x26)), unchecked((byte)(0xFA)), unchecked((byte)(0x13)), unchecked((byte)(0x94)), unchecked((byte)(0x48)), unchecked((byte)(0xF2)), unchecked((byte)(0xD0)), unchecked((byte)(0x8B)), unchecked((byte)(0x30)), unchecked((byte)(0x84)), unchecked((byte)(0x54)), unchecked((byte)(0xDF)), unchecked((byte)(0x23)), unchecked((byte)(0x19)), unchecked((byte)(0x5B)), unchecked((byte)(0x3D)), unchecked((byte)(0x59)), unchecked((byte)(0xF3)), unchecked((byte)(0xAE)), unchecked((byte)(0xA2)), unchecked((byte)(0x82)), unchecked((byte)(0x63)), unchecked((byte)(0x01)), unchecked((byte)(0x83)), unchecked((byte)(0x2E)), unchecked((byte)(0xD9)), unchecked((byte)(0x51)), unchecked((byte)(0x9B)), unchecked((byte)(0x7C)), unchecked((byte)(0xA6)), unchecked((byte)(0xEB)), unchecked((byte)(0xA5)), unchecked((byte)(0xBE)), unchecked((byte)(0x16)), unchecked((byte)(0x0C)), unchecked((byte)(0xE3)), unchecked((byte)(0x61)), unchecked((byte)(0xC0)), unchecked((byte)(0x8C)), unchecked((byte)(0x3A)), unchecked((byte)(0xF5)), unchecked((byte)(0x73)), unchecked((byte)(0x2C)), unchecked((byte)(0x25)), unchecked((byte)(0x0B)), unchecked((byte)(0xBB)), unchecked((byte)(0x4E)), unchecked((byte)(0x89)), unchecked((byte)(0x6B)), unchecked((byte)(0x53)), unchecked((byte)(0x6A)), unchecked((byte)(0xB4)), unchecked((byte)(0xF1)), unchecked((byte)(0xE1)), unchecked((byte)(0xE6)), unchecked((byte)(0xBD)), unchecked((byte)(0x45)), unchecked((byte)(0xE2)), unchecked((byte)(0xF4)), unchecked((byte)(0xB6)), unchecked((byte)(0x66)), unchecked((byte)(0xCC)), unchecked((byte)(0x95)), unchecked((byte)(0x03)), unchecked((byte)(0x56)), unchecked((byte)(0xD4)), unchecked((byte)(0x1C)), unchecked((byte)(0x1E)), unchecked((byte)(0xD7)), unchecked((byte)(0xFB)), unchecked((byte)(0xC3)), unchecked((byte)(0x8E)), unchecked((byte)(0xB5)), unchecked((byte)(0xE9)), unchecked((byte)(0xCF)), unchecked((byte)(0xBF)), unchecked((byte)(0xBA)), unchecked((byte)(0xEA)), unchecked((byte)(0x77)), unchecked((byte)(0x39)), unchecked((byte)(0xAF)), unchecked((byte)(0x33)), unchecked((byte)(0xC9)), unchecked((byte)(0x62)), unchecked((byte)(0x71)), unchecked((byte)(0x81)), unchecked((byte)(0x79)), unchecked((byte)(0x09)), unchecked((byte)(0xAD)), unchecked((byte)(0x24)), unchecked((byte)(0xCD)), unchecked((byte)(0xF9)), unchecked((byte)(0xD8)), unchecked((byte)(0xE5)), unchecked((byte)(0xC5)), unchecked((byte)(0xB9)), unchecked((byte)(0x4D)), unchecked((byte)(0x44)), unchecked((byte)(0x08)), unchecked((byte)(0x86)), unchecked((byte)(0xE7)), unchecked((byte)(0xA1)), unchecked((byte)(0x1D)), unchecked((byte)(0xAA)), unchecked((byte)(0xED)), unchecked((byte)(0x06)), unchecked((byte)(0x70)), unchecked((byte)(0xB2)), unchecked((byte)(0xD2)), unchecked((byte)(0x41)), unchecked((byte)(0x7B)), unchecked((byte)(0xA0)), unchecked((byte)(0x11)), unchecked((byte)(0x31)), unchecked((byte)(0xC2)), unchecked((byte)(0x27)), unchecked((byte)(0x90)), unchecked((byte)(0x20)), unchecked((byte)(0xF6)), unchecked((byte)(0x60)), unchecked((byte)(0xFF)), unchecked((byte)(0x96)), unchecked((byte)(0x5C)), unchecked((byte)(0xB1)), unchecked((byte)(0xAB)), unchecked((byte)(0x9E)), unchecked((byte)(0x9C)), unchecked((byte)(0x52)), unchecked((byte)(0x1B)), unchecked((byte)(0x5F)), unchecked((byte)(0x93)), unchecked((byte)(0x0A)), unchecked((byte)(0xEF)), unchecked((byte)(0x91)), unchecked((byte)(0x85)), unchecked((byte)(0x49)), unchecked((byte)(0xEE)), unchecked((byte)(0x2D)), unchecked((byte)(0x4F)), unchecked((byte)(0x8F)), unchecked((byte)(0x3B)), unchecked((byte)(0x47)), unchecked((byte)(0x87)), unchecked((byte)(0x6D)), unchecked((byte)(0x46)), unchecked((byte)(0xD6)), unchecked((byte)(0x3E)), unchecked((byte)(0x69)), unchecked((byte)(0x64)), unchecked((byte)(0x2A)), unchecked((byte)(0xCE)), unchecked((byte)(0xCB)), unchecked((byte)(0x2F)), unchecked((byte)(0xFC)), unchecked((byte)(0x97)), unchecked((byte)(0x05)), unchecked((byte)(0x7A)), unchecked((byte)(0xAC)), unchecked((byte)(0x7F)), unchecked((byte)(0xD5)), unchecked((byte)(0x1A)), unchecked((byte)(0x4B)), unchecked((byte)(0x0E)), unchecked((byte)(0xA7)), unchecked((byte)(0x5A)), unchecked((byte)(0x28)), unchecked((byte)(0x14)), unchecked((byte)(0x3F)), unchecked((byte)(0x29)), unchecked((byte)(0x88)), unchecked((byte)(0x3C)), unchecked((byte)(0x4C)), unchecked((byte)(0x02)), unchecked((byte)(0xB8)), unchecked((byte)(0xDA)), unchecked((byte)(0xB0)), unchecked((byte)(0x17)), unchecked((byte)(0x55)), unchecked((byte)(0x1F)), unchecked((byte)(0x8A)), unchecked((byte)(0x7D)), unchecked((byte)(0x57)), unchecked((byte)(0xC7)), unchecked((byte)(0x8D)), unchecked((byte)(0x74)), unchecked((byte)(0xB7)), unchecked((byte)(0xC4)), unchecked((byte)(0x9F)), unchecked((byte)(0x72)), unchecked((byte)(0x7E)), unchecked((byte)(0x15)), unchecked((byte)(0x22)), unchecked((byte)(0x12)), unchecked((byte)(0x58)), unchecked((byte)(0x07)), unchecked((byte)(0x99)), unchecked((byte)(0x34)), unchecked((byte)(0x6E)), unchecked((byte)(0x50)), unchecked((byte)(0xDE)), unchecked((byte)(0x68)), unchecked((byte)(0x65)), unchecked((byte)(0xBC)), unchecked((byte)(0xDB)), unchecked((byte)(0xF8)), unchecked((byte)(0xC8)), unchecked((byte)(0xA8)), unchecked((byte)(0x2B)), unchecked((byte)(0x40)), unchecked((byte)(0xDC)), unchecked((byte)(0xFE)), unchecked((byte)(0x32)), unchecked((byte)(0xA4)), unchecked((byte)(0xCA)), unchecked((byte)(0x10)), unchecked((byte)(0x21)), unchecked((byte)(0xF0)), unchecked((byte)(0xD3)), unchecked((byte)(0x5D)), unchecked((byte)(0x0F)), unchecked((byte)(0x00)), unchecked((byte)(0x6F)), unchecked((byte)(0x9D)), unchecked((byte)(0x36)), unchecked((byte)(0x42)), unchecked((byte)(0x4A)), unchecked((byte)(0x5E)), unchecked((byte)(0xC1)), unchecked((byte)(0xE0)) }, new byte[] { unchecked((byte)(0x75)), unchecked((byte)(0xF3)), unchecked((byte)(0xC6)), unchecked((byte)(0xF4)), unchecked((byte)(0xDB)), unchecked((byte)(0x7B)), unchecked((byte)(0xFB)), unchecked((byte)(0xC8)), unchecked((byte)(0x4A)), unchecked((byte)(0xD3)), unchecked((byte)(0xE6)), unchecked((byte)(0x6B)), unchecked((byte)(0x45)), unchecked((byte)(0x7D)), unchecked((byte)(0xE8)), unchecked((byte)(0x4B)), unchecked((byte)(0xD6)), unchecked((byte)(0x32)), unchecked((byte)(0xD8)), unchecked((byte)(0xFD)), unchecked((byte)(0x37)), unchecked((byte)(0x71)), unchecked((byte)(0xF1)), unchecked((byte)(0xE1)), unchecked((byte)(0x30)), unchecked((byte)(0x0F)), unchecked((byte)(0xF8)), unchecked((byte)(0x1B)), unchecked((byte)(0x87)), unchecked((byte)(0xFA)), unchecked((byte)(0x06)), unchecked((byte)(0x3F)), unchecked((byte)(0x5E)), unchecked((byte)(0xBA)), unchecked((byte)(0xAE)), unchecked((byte)(0x5B)), unchecked((byte)(0x8A)), unchecked((byte)(0x00)), unchecked((byte)(0xBC)), unchecked((byte)(0x9D)), unchecked((byte)(0x6D)), unchecked((byte)(0xC1)), unchecked((byte)(0xB1)), unchecked((byte)(0x0E)), unchecked((byte)(0x80)), unchecked((byte)(0x5D)), unchecked((byte)(0xD2)), unchecked((byte)(0xD5)), unchecked((byte)(0xA0)), unchecked((byte)(0x84)), unchecked((byte)(0x07)), unchecked((byte)(0x14)), unchecked((byte)(0xB5)), unchecked((byte)(0x90)), unchecked((byte)(0x2C)), unchecked((byte)(0xA3)), unchecked((byte)(0xB2)), unchecked((byte)(0x73)), unchecked((byte)(0x4C)), unchecked((byte)(0x54)), unchecked((byte)(0x92)), unchecked((byte)(0x74)), unchecked((byte)(0x36)), unchecked((byte)(0x51)), unchecked((byte)(0x38)), unchecked((byte)(0xB0)), unchecked((byte)(0xBD)), unchecked((byte)(0x5A)), unchecked((byte)(0xFC)), unchecked((byte)(0x60)), unchecked((byte)(0x62)), unchecked((byte)(0x96)), unchecked((byte)(0x6C)), unchecked((byte)(0x42)), unchecked((byte)(0xF7)), unchecked((byte)(0x10)), unchecked((byte)(0x7C)), unchecked((byte)(0x28)), unchecked((byte)(0x27)), unchecked((byte)(0x8C)), unchecked((byte)(0x13)), unchecked((byte)(0x95)), unchecked((byte)(0x9C)), unchecked((byte)(0xC7)), unchecked((byte)(0x24)), unchecked((byte)(0x46)), unchecked((byte)(0x3B)), unchecked((byte)(0x70)), unchecked((byte)(0xCA)), unchecked((byte)(0xE3)), unchecked((byte)(0x85)), unchecked((byte)(0xCB)), unchecked((byte)(0x11)), unchecked((byte)(0xD0)), unchecked((byte)(0x93)), unchecked((byte)(0xB8)), unchecked((byte)(0xA6)), unchecked((byte)(0x83)), unchecked((byte)(0x20)), unchecked((byte)(0xFF)), unchecked((byte)(0x9F)), unchecked((byte)(0x77)), unchecked((byte)(0xC3)), unchecked((byte)(0xCC)), unchecked((byte)(0x03)), unchecked((byte)(0x6F)), unchecked((byte)(0x08)), unchecked((byte)(0xBF)), unchecked((byte)(0x40)), unchecked((byte)(0xE7)), unchecked((byte)(0x2B)), unchecked((byte)(0xE2)), unchecked((byte)(0x79)), unchecked((byte)(0x0C)), unchecked((byte)(0xAA)), unchecked((byte)(0x82)), unchecked((byte)(0x41)), unchecked((byte)(0x3A)), unchecked((byte)(0xEA)), unchecked((byte)(0xB9)), unchecked((byte)(0xE4)), unchecked((byte)(0x9A)), unchecked((byte)(0xA4)), unchecked((byte)(0x97)), unchecked((byte)(0x7E)), unchecked((byte)(0xDA)), unchecked((byte)(0x7A)), unchecked((byte)(0x17)), unchecked((byte)(0x66)), unchecked((byte)(0x94)), unchecked((byte)(0xA1)), unchecked((byte)(0x1D)), unchecked((byte)(0x3D)), unchecked((byte)(0xF0)), unchecked((byte)(0xDE)), unchecked((byte)(0xB3)), unchecked((byte)(0x0B)), unchecked((byte)(0x72)), unchecked((byte)(0xA7)), unchecked((byte)(0x1C)), unchecked((byte)(0xEF)), unchecked((byte)(0xD1)), unchecked((byte)(0x53)), unchecked((byte)(0x3E)), unchecked((byte)(0x8F)), unchecked((byte)(0x33)), unchecked((byte)(0x26)), unchecked((byte)(0x5F)), unchecked((byte)(0xEC)), unchecked((byte)(0x76)), unchecked((byte)(0x2A)), unchecked((byte)(0x49)), unchecked((byte)(0x81)), unchecked((byte)(0x88)), unchecked((byte)(0xEE)), unchecked((byte)(0x21)), unchecked((byte)(0xC4)), unchecked((byte)(0x1A)), unchecked((byte)(0xEB)), unchecked((byte)(0xD9)), unchecked((byte)(0xC5)), unchecked((byte)(0x39)), unchecked((byte)(0x99)), unchecked((byte)(0xCD)), unchecked((byte)(0xAD)), unchecked((byte)(0x31)), unchecked((byte)(0x8B)), unchecked((byte)(0x01)), unchecked((byte)(0x18)), unchecked((byte)(0x23)), unchecked((byte)(0xDD)), unchecked((byte)(0x1F)), unchecked((byte)(0x4E)), unchecked((byte)(0x2D)), unchecked((byte)(0xF9)), unchecked((byte)(0x48)), unchecked((byte)(0x4F)), unchecked((byte)(0xF2)), unchecked((byte)(0x65)), unchecked((byte)(0x8E)), unchecked((byte)(0x78)), unchecked((byte)(0x5C)), unchecked((byte)(0x58)), unchecked((byte)(0x19)), unchecked((byte)(0x8D)), unchecked((byte)(0xE5)), unchecked((byte)(0x98)), unchecked((byte)(0x57)), unchecked((byte)(0x67)), unchecked((byte)(0x7F)), unchecked((byte)(0x05)), unchecked((byte)(0x64)), unchecked((byte)(0xAF)), unchecked((byte)(0x63)), unchecked((byte)(0xB6)), unchecked((byte)(0xFE)), unchecked((byte)(0xF5)), unchecked((byte)(0xB7)), unchecked((byte)(0x3C)), unchecked((byte)(0xA5)), unchecked((byte)(0xCE)), unchecked((byte)(0xE9)), unchecked((byte)(0x68)), unchecked((byte)(0x44)), unchecked((byte)(0xE0)), unchecked((byte)(0x4D)), unchecked((byte)(0x43)), unchecked((byte)(0x69)), unchecked((byte)(0x29)), unchecked((byte)(0x2E)), unchecked((byte)(0xAC)), unchecked((byte)(0x15)), unchecked((byte)(0x59)), unchecked((byte)(0xA8)), unchecked((byte)(0x0A)), unchecked((byte)(0x9E)), unchecked((byte)(0x6E)), unchecked((byte)(0x47)), unchecked((byte)(0xDF)), unchecked((byte)(0x34)), unchecked((byte)(0x35)), unchecked((byte)(0x6A)), unchecked((byte)(0xCF)), unchecked((byte)(0xDC)), unchecked((byte)(0x22)), unchecked((byte)(0xC9)), unchecked((byte)(0xC0)), unchecked((byte)(0x9B)), unchecked((byte)(0x89)), unchecked((byte)(0xD4)), unchecked((byte)(0xED)), unchecked((byte)(0xAB)), unchecked((byte)(0x12)), unchecked((byte)(0xA2)), unchecked((byte)(0x0D)), unchecked((byte)(0x52)), unchecked((byte)(0xBB)), unchecked((byte)(0x02)), unchecked((byte)(0x2F)), unchecked((byte)(0xA9)), unchecked((byte)(0xD7)), unchecked((byte)(0x61)), unchecked((byte)(0x1E)), unchecked((byte)(0xB4)), unchecked((byte)(0x50)), unchecked((byte)(0x04)), unchecked((byte)(0xF6)), unchecked((byte)(0xC2)), unchecked((byte)(0x16)), unchecked((byte)(0x25)), unchecked((byte)(0x86)), unchecked((byte)(0x56)), unchecked((byte)(0x55)), unchecked((byte)(0x09)), unchecked((byte)(0xBE)), unchecked((byte)(0x91)) } };

	/// <summary>
	/// Define the fixed p0/p1 permutations used in keyed S-box lookup.
	/// By changing the following constant definitions, the S-boxes will
	/// automatically get changed in the Twofish engine.
	/// </summary>
	private const int P_00 = 1;

	private const int P_01 = 0;

	private const int P_02 = 0;

	private const int P_03 = P_01 ^ 1;

	private const int P_04 = 1;

	private const int P_10 = 0;

	private const int P_11 = 0;

	private const int P_12 = 1;

	private const int P_13 = P_11 ^ 1;

	private const int P_14 = 0;

	private const int P_20 = 1;

	private const int P_21 = 1;

	private const int P_22 = 0;

	private const int P_23 = P_21 ^ 1;

	private const int P_24 = 0;

	private const int P_30 = 0;

	private const int P_31 = 1;

	private const int P_32 = 1;

	private const int P_33 = P_31 ^ 1;

	private const int P_34 = 1;

	/* Primitive polynomial for GF(256) */
	private const int GF256_FDBK = 0x169;

	private const int GF256_FDBK_2 = GF256_FDBK / 2;

	private const int GF256_FDBK_4 = GF256_FDBK / 4;

	private const int RS_GF_FDBK = 0x14D;

	// field generator
	//====================================
	// Useful constants
	//====================================
	private const int ROUNDS = 16;

	private const int MAX_ROUNDS = 16;

	// bytes = 128 bits
	private const int BLOCK_SIZE = 16;

	// bytes = 128 bits
	private const int MAX_KEY_BITS = 256;

	private const int INPUT_WHITEN = 0;

	private const int OUTPUT_WHITEN = INPUT_WHITEN + BLOCK_SIZE / 4;

	// 4
	private const int ROUND_SUBKEYS = OUTPUT_WHITEN + BLOCK_SIZE / 4;

	// 8
	private const int TOTAL_SUBKEYS = ROUND_SUBKEYS + 2 * MAX_ROUNDS;

	// 40
	private const int SK_STEP = 0x02020202;

	private const int SK_BUMP = 0x01010101;

	private const int SK_ROTL = 9;

	private bool encrypting = false;

	private int[] gMDS0 = new int[MAX_KEY_BITS];

	private int[] gMDS1 = new int[MAX_KEY_BITS];

	private int[] gMDS2 = new int[MAX_KEY_BITS];

	private int[] gMDS3 = new int[MAX_KEY_BITS];

	/// <summary>
	/// gSubKeys[] and gSBox[] are eventually used in the
	/// encryption and decryption methods.
	/// </summary>
	private int[] gSubKeys;

	private int[] gSBox;

	private int k64Cnt = 0;

	private byte[] workingKey = null;

	public TwofishEngine() {
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, 256));
		// calculate the MDS matrix
		int[] m1 = new int[2];
		int[] mX = new int[2];
		int[] mY = new int[2];
		int j;
		for (int i = 0; i < MAX_KEY_BITS; i++) {
			j = P[0][i] & 0xff;
			m1[0] = j;
			mX[0] = Mx_X(j) & 0xff;
			mY[0] = Mx_Y(j) & 0xff;
			j = P[1][i] & 0xff;
			m1[1] = j;
			mX[1] = Mx_X(j) & 0xff;
			mY[1] = Mx_Y(j) & 0xff;
			gMDS0[i] = m1[P_00] | mX[P_00] << 8 | mY[P_00] << 16 | mY[P_00] << 24;
			gMDS1[i] = mY[P_10] | mY[P_10] << 8 | mX[P_10] << 16 | m1[P_10] << 24;
			gMDS2[i] = mX[P_20] | mY[P_20] << 8 | m1[P_20] << 16 | mY[P_20] << 24;
			gMDS3[i] = mX[P_30] | m1[P_30] << 8 | mY[P_30] << 16 | mX[P_30] << 24;
		}
	}

	/// <summary>initialise a Twofish cipher.</summary>
	/// <param name="encrypting">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public void Init(bool encrypting, ICipherParameters @params) {
		if (@params is KeyParameter) {
			this.encrypting = encrypting;
			this.workingKey = ((KeyParameter)@params).Key;
			int keyBits = this.workingKey.Length * 8;
			switch (keyBits) {
			case 128:
			case 192:
			case 256:
				break;
			default:
				throw new System.ArgumentException("Key length not 128/192/256 bits.");
			}
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, keyBits, @params, Utils.GetPurpose(encrypting)));
			this.k64Cnt = this.workingKey.Length / 8;
			SetKey(this.workingKey);
			return;
		}
		throw new System.ArgumentException("invalid parameter passed to Twofish init - " + @params.GetType().GetName());
	}

	public string AlgorithmName {
		get {
			return "Twofish";
		}
	}

	public int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (workingKey == null) {
			throw new System.InvalidOperationException("Twofish not initialised");
		}
		if ((inOff + BLOCK_SIZE) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + BLOCK_SIZE) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		if (encrypting) {
			EncryptBlock(@in, inOff, @out, outOff);
		}
		else {
			DecryptBlock(@in, inOff, @out, outOff);
		}
		return BLOCK_SIZE;
	}

	public void Reset() {
		if (this.workingKey != null) {
			SetKey(this.workingKey);
		}
	}

	public int GetBlockSize() {
		return BLOCK_SIZE;
	}

	//==================================
	// Private Implementation
	//==================================
	private void SetKey(byte[] key) {
		int[] k32e = new int[MAX_KEY_BITS / 64];
		// 4
		int[] k32o = new int[MAX_KEY_BITS / 64];
		// 4
		int[] sBoxKeys = new int[MAX_KEY_BITS / 64];
		// 4
		gSubKeys = new int[TOTAL_SUBKEYS];
		/*
		 * k64Cnt is the number of 8 byte blocks (64 chunks) that are in the input key.
		 * The input key is 16, 24 or 32 bytes, so the range for k64Cnt is 2..4
		 */
		for (int i = 0; i < k64Cnt; i++) {
			int p = i * 8;
			k32e[i] = Pack.LittleEndianToInt(key, p);
			k32o[i] = Pack.LittleEndianToInt(key, p + 4);
			sBoxKeys[k64Cnt - 1 - i] = RS_MDS_Encode(k32e[i], k32o[i]);
		}
		int q;
		int A;
		int B;
		for (int i = 0; i < TOTAL_SUBKEYS / 2; i++) {
			q = i * SK_STEP;
			A = F32(q, k32e);
			B = F32(q + SK_BUMP, k32o);
			B = Integers.RotateLeft(B, 8);
			A += B;
			gSubKeys[i * 2] = A;
			A += B;
			gSubKeys[i * 2 + 1] = A << SK_ROTL | A >>> (32 - SK_ROTL);
		}
		/*
		 * fully expand the table for speed
		 */
		int k0 = sBoxKeys[0];
		int k1 = sBoxKeys[1];
		int k2 = sBoxKeys[2];
		int k3 = sBoxKeys[3];
		int b0;
		int b1;
		int b2;
		int b3;
		gSBox = new int[4 * MAX_KEY_BITS];
		for (int i = 0; i < MAX_KEY_BITS; i++) {
			b0 = b1 = b2 = b3 = i;
			switch (k64Cnt & 3) {
			case 1:
				gSBox[i * 2] = gMDS0[(P[P_01][b0] & 0xff) ^ B0(k0)];
				gSBox[i * 2 + 1] = gMDS1[(P[P_11][b1] & 0xff) ^ B1(k0)];
				gSBox[i * 2 + 0x200] = gMDS2[(P[P_21][b2] & 0xff) ^ B2(k0)];
				gSBox[i * 2 + 0x201] = gMDS3[(P[P_31][b3] & 0xff) ^ B3(k0)];
				break;
			case 0:
				// 256 bits of key
				b0 = (P[P_04][b0] & 0xff) ^ B0(k3);
				b1 = (P[P_14][b1] & 0xff) ^ B1(k3);
				b2 = (P[P_24][b2] & 0xff) ^ B2(k3);
				b3 = (P[P_34][b3] & 0xff) ^ B3(k3);
				goto case 3;
			// fall through, having pre-processed b[0]..b[3] with k32[3]
			case 3:
				// 192 bits of key
				b0 = (P[P_03][b0] & 0xff) ^ B0(k2);
				b1 = (P[P_13][b1] & 0xff) ^ B1(k2);
				b2 = (P[P_23][b2] & 0xff) ^ B2(k2);
				b3 = (P[P_33][b3] & 0xff) ^ B3(k2);
				goto case 2;
			// fall through, having pre-processed b[0]..b[3] with k32[2]
			case 2:
				// 128 bits of key
				gSBox[i * 2] = gMDS0[(P[P_01][(P[P_02][b0] & 0xff) ^ B0(k1)] & 0xff) ^ B0(k0)];
				gSBox[i * 2 + 1] = gMDS1[(P[P_11][(P[P_12][b1] & 0xff) ^ B1(k1)] & 0xff) ^ B1(k0)];
				gSBox[i * 2 + 0x200] = gMDS2[(P[P_21][(P[P_22][b2] & 0xff) ^ B2(k1)] & 0xff) ^ B2(k0)];
				gSBox[i * 2 + 0x201] = gMDS3[(P[P_31][(P[P_32][b3] & 0xff) ^ B3(k1)] & 0xff) ^ B3(k0)];
				break;
			}
		}
		/*
		 * the function exits having setup the gSBox with the
		 * input key material.
		 */
	}

	/// <summary>
	/// Encrypt the given input starting at the given offset and place
	/// the result in the provided buffer starting at the given offset.
	/// The input will be an exact multiple of our blocksize.
	///
	/// encryptBlock uses the pre-calculated gSBox[] and subKey[]
	/// arrays.
	/// </summary>
	private void EncryptBlock(byte[] src, int srcIndex, byte[] dst, int dstIndex) {
		int x0 = Pack.LittleEndianToInt(src, srcIndex) ^ gSubKeys[INPUT_WHITEN];
		int x1 = Pack.LittleEndianToInt(src, srcIndex + 4) ^ gSubKeys[INPUT_WHITEN + 1];
		int x2 = Pack.LittleEndianToInt(src, srcIndex + 8) ^ gSubKeys[INPUT_WHITEN + 2];
		int x3 = Pack.LittleEndianToInt(src, srcIndex + 12) ^ gSubKeys[INPUT_WHITEN + 3];
		int k = ROUND_SUBKEYS;
		int t0;
		int t1;
		for (int r = 0; r < ROUNDS; r += 2) {
			t0 = Fe32_0(x0);
			t1 = Fe32_3(x1);
			x2 ^= t0 + t1 + gSubKeys[k++];
			x2 = Integers.RotateRight(x2, 1);
			x3 = Integers.RotateLeft(x3, 1) ^ (t0 + 2 * t1 + gSubKeys[k++]);
			t0 = Fe32_0(x2);
			t1 = Fe32_3(x3);
			x0 ^= t0 + t1 + gSubKeys[k++];
			x0 = Integers.RotateRight(x0, 1);
			x1 = Integers.RotateLeft(x1, 1) ^ (t0 + 2 * t1 + gSubKeys[k++]);
		}
		Pack.IntToLittleEndian(x2 ^ gSubKeys[OUTPUT_WHITEN], dst, dstIndex);
		Pack.IntToLittleEndian(x3 ^ gSubKeys[OUTPUT_WHITEN + 1], dst, dstIndex + 4);
		Pack.IntToLittleEndian(x0 ^ gSubKeys[OUTPUT_WHITEN + 2], dst, dstIndex + 8);
		Pack.IntToLittleEndian(x1 ^ gSubKeys[OUTPUT_WHITEN + 3], dst, dstIndex + 12);
	}

	/// <summary>
	/// Decrypt the given input starting at the given offset and place
	/// the result in the provided buffer starting at the given offset.
	/// The input will be an exact multiple of our blocksize.
	/// </summary>
	private void DecryptBlock(byte[] src, int srcIndex, byte[] dst, int dstIndex) {
		int x2 = Pack.LittleEndianToInt(src, srcIndex) ^ gSubKeys[OUTPUT_WHITEN];
		int x3 = Pack.LittleEndianToInt(src, srcIndex + 4) ^ gSubKeys[OUTPUT_WHITEN + 1];
		int x0 = Pack.LittleEndianToInt(src, srcIndex + 8) ^ gSubKeys[OUTPUT_WHITEN + 2];
		int x1 = Pack.LittleEndianToInt(src, srcIndex + 12) ^ gSubKeys[OUTPUT_WHITEN + 3];
		int k = ROUND_SUBKEYS + 2 * ROUNDS - 1;
		int t0;
		int t1;
		for (int r = 0; r < ROUNDS; r += 2) {
			t0 = Fe32_0(x2);
			t1 = Fe32_3(x3);
			x1 ^= t0 + 2 * t1 + gSubKeys[k--];
			x0 = Integers.RotateLeft(x0, 1) ^ (t0 + t1 + gSubKeys[k--]);
			x1 = Integers.RotateRight(x1, 1);
			t0 = Fe32_0(x0);
			t1 = Fe32_3(x1);
			x3 ^= t0 + 2 * t1 + gSubKeys[k--];
			x2 = Integers.RotateLeft(x2, 1) ^ (t0 + t1 + gSubKeys[k--]);
			x3 = Integers.RotateRight(x3, 1);
		}
		Pack.IntToLittleEndian(x0 ^ gSubKeys[INPUT_WHITEN], dst, dstIndex);
		Pack.IntToLittleEndian(x1 ^ gSubKeys[INPUT_WHITEN + 1], dst, dstIndex + 4);
		Pack.IntToLittleEndian(x2 ^ gSubKeys[INPUT_WHITEN + 2], dst, dstIndex + 8);
		Pack.IntToLittleEndian(x3 ^ gSubKeys[INPUT_WHITEN + 3], dst, dstIndex + 12);
	}

	/*
	 * TODO:  This can be optimised and made cleaner by combining
	 * the functionality in this function and applying it appropriately
	 * to the creation of the subkeys during key setup.
	 */
	private int F32(int x, int[] k32) {
		int b0 = B0(x);
		int b1 = B1(x);
		int b2 = B2(x);
		int b3 = B3(x);
		int k0 = k32[0];
		int k1 = k32[1];
		int k2 = k32[2];
		int k3 = k32[3];
		int result = 0;
		switch (k64Cnt & 3) {
		case 1:
			result = gMDS0[(P[P_01][b0] & 0xff) ^ B0(k0)] ^ gMDS1[(P[P_11][b1] & 0xff) ^ B1(k0)] ^ gMDS2[(P[P_21][b2] & 0xff) ^ B2(k0)] ^ gMDS3[(P[P_31][b3] & 0xff) ^ B3(k0)];
			break;
		case 0:
			/* 256 bits of key */
			b0 = (P[P_04][b0] & 0xff) ^ B0(k3);
			b1 = (P[P_14][b1] & 0xff) ^ B1(k3);
			b2 = (P[P_24][b2] & 0xff) ^ B2(k3);
			b3 = (P[P_34][b3] & 0xff) ^ B3(k3);
			goto case 3;
		case 3:
			b0 = (P[P_03][b0] & 0xff) ^ B0(k2);
			b1 = (P[P_13][b1] & 0xff) ^ B1(k2);
			b2 = (P[P_23][b2] & 0xff) ^ B2(k2);
			b3 = (P[P_33][b3] & 0xff) ^ B3(k2);
			goto case 2;
		case 2:
			result = gMDS0[(P[P_01][(P[P_02][b0] & 0xff) ^ B0(k1)] & 0xff) ^ B0(k0)] ^ gMDS1[(P[P_11][(P[P_12][b1] & 0xff) ^ B1(k1)] & 0xff) ^ B1(k0)] ^ gMDS2[(P[P_21][(P[P_22][b2] & 0xff) ^ B2(k1)] & 0xff) ^ B2(k0)] ^ gMDS3[(P[P_31][(P[P_32][b3] & 0xff) ^ B3(k1)] & 0xff) ^ B3(k0)];
			break;
		}
		return result;
	}

	/// <summary>
	/// Use (12, 8) Reed-Solomon code over GF(256) to produce
	/// a key S-box 32-bit entity from 2 key material 32-bit
	/// entities.
	/// </summary>
	/// <param name="k0">first 32-bit entity</param>
	/// <param name="k1">second 32-bit entity</param>
	/// <returns>Remainder polynomial generated using RS code</returns>
	private int RS_MDS_Encode(int k0, int k1) {
		int r = k1;
		for (int i = 0; i < 4; i++) {
			r = RS_rem(r);
		}
		r ^= k0;
		for (int i = 0; i < 4; i++) {
			r = RS_rem(r);
		}
		return r;
	}

	/// <summary>Reed-Solomon code parameters: (12,8) reversible code:</summary>
	/// <remarks>
	/// <code>
	/// g(x) = x^4 + (a+1/a)x^3 + ax^2 + (a+1/a)x + 1
	/// </code>
	/// where a = primitive root of field generator 0x14D
	/// </remarks>
	private int RS_rem(int x) {
		int b = (x >>> 24) & 0xff;
		int g2 = ((b << 1) ^ ((b & 0x80) != 0 ? RS_GF_FDBK : 0)) & 0xff;
		int g3 = ((b >>> 1) ^ ((b & 0x01) != 0 ? (RS_GF_FDBK >>> 1) : 0)) ^ g2;
		return ((x << 8) ^ (g3 << 24) ^ (g2 << 16) ^ (g3 << 8) ^ b);
	}

	private int LFSR1(int x) {
		return (x >> 1) ^ (((x & 0x01) != 0) ? GF256_FDBK_2 : 0);
	}

	private int LFSR2(int x) {
		return (x >> 2) ^ (((x & 0x02) != 0) ? GF256_FDBK_2 : 0) ^ (((x & 0x01) != 0) ? GF256_FDBK_4 : 0);
	}

	private int Mx_X(int x) {
		return x ^ LFSR2(x);
	}

	// 5B
	private int Mx_Y(int x) {
		return x ^ LFSR1(x) ^ LFSR2(x);
	}

	// EF
	private int B0(int x) {
		return x & 0xff;
	}

	private int B1(int x) {
		return (x >>> 8) & 0xff;
	}

	private int B2(int x) {
		return (x >>> 16) & 0xff;
	}

	private int B3(int x) {
		return (x >>> 24) & 0xff;
	}

	private int Fe32_0(int x) {
		return gSBox[0x000 + 2 * (x & 0xff)] ^ gSBox[0x001 + 2 * ((x >>> 8) & 0xff)] ^ gSBox[0x200 + 2 * ((x >>> 16) & 0xff)] ^ gSBox[0x201 + 2 * ((x >>> 24) & 0xff)];
	}

	private int Fe32_3(int x) {
		return gSBox[0x000 + 2 * ((x >>> 24) & 0xff)] ^ gSBox[0x001 + 2 * (x & 0xff)] ^ gSBox[0x200 + 2 * ((x >>> 8) & 0xff)] ^ gSBox[0x201 + 2 * ((x >>> 16) & 0xff)];
	}
}
