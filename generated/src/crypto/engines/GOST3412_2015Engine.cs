namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Implementation of GOST 3412 2015 (aka "Kuznyechik") RFC 7801, GOST 3412</summary>
public partial class Gost3412_2015Engine : IBlockCipher {
	private static readonly byte[] PI;

	private static readonly byte[] inversePI;

	private static readonly byte[] lFactors;

	/*
	 * Precomputed lookup tables for the linear transform L (and its inverse) of
	 * GOST 34.12-2015. L is the LFSR R applied 16 times; since L is GF(2^8)-linear
	 * over the 16-byte block, L(data) = XOR_i LT[i][data[i]], where LT[i][v] is L
	 * applied to the block holding v at position i and 0 elsewhere. Each 16-byte
	 * row is held as two longs (bytes 0-7 / 8-15, big-endian). The tables are
	 * generated from the original R^16 / inverseR^16 over the GF(2^8) multiply
	 * table, so the result is byte-identical to the per-byte LFSR implementation
	 * while replacing ~256 table lookups + 16 register shifts per L with 16
	 * row-XORs. This is information-equivalent to the existing S-box / GF-multiply
	 * lookups (indexed by the same secret block bytes), so it does not change the
	 * engine's cache constant-time posture.
	 */
	private static readonly long[][] forwardT0;

	private static readonly long[][] forwardT1;

	private static readonly long[][] inverseT0;

	private static readonly long[][] inverseT1;

	/*
	 * LS tables fold the S-box into the linear transform (LSX round = X then L(S(.))).
	 * Since the S-box is applied before the (linear) L, L(S(x)) = XOR_i LST[i][x[i]]
	 * with LST[i][v] = L(S(v) at position i) = forwardT[i][PI[v]]; likewise for the
	 * equivalent inverse round invL(invS(.)) the LFSR-and-substitution fold is
	 * inverseLST[i][v] = inverseT[i][inversePI[v]]. Indexed by the same secret block
	 * bytes the S-box already indexes, so still information-equivalent / CT-neutral.
	 */
	private static readonly long[][] forwardLST0;

	private static readonly long[][] forwardLST1;

	private static readonly long[][] inverseLST0;

	private static readonly long[][] inverseLST1;

	protected const int BLOCK_SIZE = 16;

	private int KEY_LENGTH = 32;

	private int SUB_LENGTH;

	private byte[][] subKeys = null;

	private byte[][] invSubKeys = null;

	private bool forEncryption;

	private static byte[][] Init_gf256_mul_table() {
		byte[][] mul_table = new byte[256][];
		for (int x = 0; x < 256; x++) {
			mul_table[x] = new byte[256];
			for (int y = 0; y < 256; y++) {
				mul_table[x][y] = Kuz_mul_gf256_slow((byte)x, (byte)y);
			}
		}
		return mul_table;
	}

	private static byte Kuz_mul_gf256_slow(byte a, byte b) {
		byte p = 0;
		byte counter;
		byte hi_bit_set;
		for (counter = 0; (sbyte)counter < 8 && a != 0 && b != 0; counter++) {
			if ((b & 1) != 0) {
				p ^= a;
			}
			hi_bit_set = (byte)(a & 0x80);
			a = unchecked((byte)((sbyte)a << 1));
			if (hi_bit_set != 0) {
				a = unchecked((byte)(a ^ (0xc3)));
				/* x^8 + x^7 + x^6 + x + 1 */
			}
			b = unchecked((byte)((sbyte)b >> 1));
		}
		return p;
	}

	public virtual string AlgorithmName {
		get {
			return "GOST3412_2015";
		}
	}

	public virtual int GetBlockSize() {
		return BLOCK_SIZE;
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (@params is KeyParameter) {
			this.forEncryption = forEncryption;
			GenerateSubKeys(((KeyParameter)@params).Key);
		}
		else if (@params != null) {
			throw new System.ArgumentException("invalid parameter passed to GOST3412_2015 init - " + @params.GetType().GetName());
		}
	}

	private void GenerateSubKeys(byte[] userKey) {
		if (userKey.Length != KEY_LENGTH) {
			throw new System.ArgumentException("Key length invalid. Key needs to be 32 byte - 256 bit!!!");
		}
		subKeys = new byte[10][];
		for (int i = 0; i < 10; i++) {
			subKeys[i] = new byte[SUB_LENGTH];
		}
		byte[] x = new byte[SUB_LENGTH];
		byte[] y = new byte[SUB_LENGTH];
		for (int i = 0; i < SUB_LENGTH; i++) {
			subKeys[0][i] = x[i] = userKey[i];
			subKeys[1][i] = y[i] = userKey[i + SUB_LENGTH];
		}
		byte[] c = new byte[SUB_LENGTH];
		for (int k = 1; k < 5; k++) {
			for (int j = 1; j <= 8; j++) {
				C(c, 8 * (k - 1) + j);
				F(c, x, y);
			}
			JavaSystem.Arraycopy(x, 0, subKeys[2 * k], 0, SUB_LENGTH);
			JavaSystem.Arraycopy(y, 0, subKeys[2 * k + 1], 0, SUB_LENGTH);
		}
		// For the equivalent-decryption round (which applies the inverse S-box
		// before the inverse linear transform) the inner round keys are pushed
		// through inverseL once, at key-schedule time.
		invSubKeys = new byte[9][];
		for (int i = 1; i <= 8; i++) {
			byte[] ik = global::Org.BouncyCastle.Utilities.Arrays.Clone(subKeys[i]);
			InverseL(ik);
			invSubKeys[i] = ik;
		}
	}

	private void C(byte[] c, int i) {
		global::Org.BouncyCastle.Utilities.Arrays.Clear(c);
		c[15] = (byte)i;
		L(c);
	}

	private void F(byte[] k, byte[] a1, byte[] a0) {
		byte[] temp = LSX(k, a1);
		X(temp, a0);
		JavaSystem.Arraycopy(a1, 0, a0, 0, SUB_LENGTH);
		JavaSystem.Arraycopy(temp, 0, a1, 0, SUB_LENGTH);
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (subKeys == null) {
			throw new System.InvalidOperationException("GOST3412_2015 engine not initialised");
		}
		if ((inOff + BLOCK_SIZE) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + BLOCK_SIZE) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		GOST3412_2015Func(@in, inOff, @out, outOff);
		return BLOCK_SIZE;
	}

	private void GOST3412_2015Func(byte[] @in, int inOff, byte[] @out, int outOff) {
		byte[] block = new byte[BLOCK_SIZE];
		JavaSystem.Arraycopy(@in, inOff, block, 0, BLOCK_SIZE);
		if (forEncryption) {
			for (int i = 0; i < 9; i++) {
				X(block, subKeys[i]);
				LS(block);
			}
			X(block, subKeys[9]);
		}
		else {
			// Equivalent decryption: w = invL(C ^ K9); for i=8..1: w = invLS(w) ^ invL(Ki);
			// P = invS(w) ^ K0. invLS folds inverseS into the inverse linear tables, and the
			// inner round keys are pre-transformed (invSubKeys[i] = inverseL(Ki)).
			X(block, subKeys[9]);
			InverseL(block);
			for (int i = 8; i >= 1; i--) {
				InverseLS(block);
				X(block, invSubKeys[i]);
			}
			InverseS(block);
			X(block, subKeys[0]);
		}
		JavaSystem.Arraycopy(block, 0, @out, outOff, BLOCK_SIZE);
	}

	private byte[] LSX(byte[] k, byte[] a) {
		byte[] result = global::Org.BouncyCastle.Utilities.Arrays.CopyOf(k, k.Length);
		X(result, a);
		S(result);
		L(result);
		return result;
	}

	private void X(byte[] result, byte[] data) {
		for (int i = 0; i < result.Length; i++) {
			result[i] ^= data[i];
		}
	}

	private void S(byte[] data) {
		for (int i = 0; i < data.Length; i++) {
			data[i] = PI[UnsignedByte(data[i])];
		}
	}

	private void InverseS(byte[] data) {
		for (int i = 0; i < data.Length; i++) {
			data[i] = inversePI[UnsignedByte(data[i])];
		}
	}

	private int UnsignedByte(byte b) {
		return b & 0xFF;
	}

	private void L(byte[] data) {
		long r0 = 0;
		long r1 = 0;
		for (int i = 0; i < 16; i++) {
			int v = data[i] & 0xFF;
			r0 ^= forwardT0[i][v];
			r1 ^= forwardT1[i][v];
		}
		Pack.LongToBigEndian(r0, data, 0);
		Pack.LongToBigEndian(r1, data, 8);
	}

	private void InverseL(byte[] data) {
		long r0 = 0;
		long r1 = 0;
		for (int i = 0; i < 16; i++) {
			int v = data[i] & 0xFF;
			r0 ^= inverseT0[i][v];
			r1 ^= inverseT1[i][v];
		}
		Pack.LongToBigEndian(r0, data, 0);
		Pack.LongToBigEndian(r1, data, 8);
	}

	private void LS(byte[] data) {
		long r0 = 0;
		long r1 = 0;
		for (int i = 0; i < 16; i++) {
			int v = data[i] & 0xFF;
			r0 ^= forwardLST0[i][v];
			r1 ^= forwardLST1[i][v];
		}
		Pack.LongToBigEndian(r0, data, 0);
		Pack.LongToBigEndian(r1, data, 8);
	}

	private void InverseLS(byte[] data) {
		long r0 = 0;
		long r1 = 0;
		for (int i = 0; i < 16; i++) {
			int v = data[i] & 0xFF;
			r0 ^= inverseLST0[i][v];
			r1 ^= inverseLST1[i][v];
		}
		Pack.LongToBigEndian(r0, data, 0);
		Pack.LongToBigEndian(r1, data, 8);
	}

	/*
	 * Build-time helpers (used only to populate the static L tables): the original
	 * per-byte LFSR step R, its inverse, and the linear functional l over the
	 * GF(2^8) multiply table. Driving R^16 / inverseR^16 over the unit vectors is
	 * what makes the precomputed tables byte-identical to the old implementation.
	 */
	private static byte LSlow(byte[] data, byte[][] gfMul) {
		byte x = data[15];
		for (int i = 14; i >= 0; i--) {
			x ^= gfMul[data[i] & 0xFF][lFactors[i] & 0xFF];
		}
		return x;
	}

	private static void RSlow(byte[] data, byte[][] gfMul) {
		byte z = LSlow(data, gfMul);
		JavaSystem.Arraycopy(data, 0, data, 1, 15);
		data[0] = z;
	}

	private static void InverseRSlow(byte[] data, byte[][] gfMul) {
		byte[] temp = new byte[16];
		JavaSystem.Arraycopy(data, 1, temp, 0, 15);
		temp[15] = data[0];
		byte z = LSlow(temp, gfMul);
		JavaSystem.Arraycopy(data, 1, data, 0, 15);
		data[15] = z;
	}

	public virtual void Reset() {
	}

	static Gost3412_2015Engine() {
		PI = new byte[] { unchecked((byte)(-4)), unchecked((byte)(-18)), unchecked((byte)(-35)), 17, unchecked((byte)(-49)), 110, 49, 22, unchecked((byte)(-5)), unchecked((byte)(-60)), unchecked((byte)(-6)), unchecked((byte)(-38)), 35, unchecked((byte)(-59)), 4, 77, unchecked((byte)(-23)), 119, unchecked((byte)(-16)), unchecked((byte)(-37)), unchecked((byte)(-109)), 46, unchecked((byte)(-103)), unchecked((byte)(-70)), 23, 54, unchecked((byte)(-15)), unchecked((byte)(-69)), 20, unchecked((byte)(-51)), 95, unchecked((byte)(-63)), unchecked((byte)(-7)), 24, 101, 90, unchecked((byte)(-30)), 92, unchecked((byte)(-17)), 33, unchecked((byte)(-127)), 28, 60, 66, unchecked((byte)(-117)), 1, unchecked((byte)(-114)), 79, 5, unchecked((byte)(-124)), 2, unchecked((byte)(-82)), unchecked((byte)(-29)), 106, unchecked((byte)(-113)), unchecked((byte)(-96)), 6, 11, unchecked((byte)(-19)), unchecked((byte)(-104)), 127, unchecked((byte)(-44)), unchecked((byte)(-45)), 31, unchecked((byte)(-21)), 52, 44, 81, unchecked((byte)(-22)), unchecked((byte)(-56)), 72, unchecked((byte)(-85)), unchecked((byte)(-14)), 42, 104, unchecked((byte)(-94)), unchecked((byte)(-3)), 58, unchecked((byte)(-50)), unchecked((byte)(-52)), unchecked((byte)(-75)), 112, 14, 86, 8, 12, 118, 18, unchecked((byte)(-65)), 114, 19, 71, unchecked((byte)(-100)), unchecked((byte)(-73)), 93, unchecked((byte)(-121)), 21, unchecked((byte)(-95)), unchecked((byte)(-106)), 41, 16, 123, unchecked((byte)(-102)), unchecked((byte)(-57)), unchecked((byte)(-13)), unchecked((byte)(-111)), 120, 111, unchecked((byte)(-99)), unchecked((byte)(-98)), unchecked((byte)(-78)), unchecked((byte)(-79)), 50, 117, 25, 61, unchecked((byte)(-1)), 53, unchecked((byte)(-118)), 126, 109, 84, unchecked((byte)(-58)), unchecked((byte)(-128)), unchecked((byte)(-61)), unchecked((byte)(-67)), 13, 87, unchecked((byte)(-33)), unchecked((byte)(-11)), 36, unchecked((byte)(-87)), 62, unchecked((byte)(-88)), 67, unchecked((byte)(-55)), unchecked((byte)(-41)), 121, unchecked((byte)(-42)), unchecked((byte)(-10)), 124, 34, unchecked((byte)(-71)), 3, unchecked((byte)(-32)), 15, unchecked((byte)(-20)), unchecked((byte)(-34)), 122, unchecked((byte)(-108)), unchecked((byte)(-80)), unchecked((byte)(-68)), unchecked((byte)(-36)), unchecked((byte)(-24)), 40, 80, 78, 51, 10, 74, unchecked((byte)(-89)), unchecked((byte)(-105)), 96, 115, 30, 0, 98, 68, 26, unchecked((byte)(-72)), 56, unchecked((byte)(-126)), 100, unchecked((byte)(-97)), 38, 65, unchecked((byte)(-83)), 69, 70, unchecked((byte)(-110)), 39, 94, 85, 47, unchecked((byte)(-116)), unchecked((byte)(-93)), unchecked((byte)(-91)), 125, 105, unchecked((byte)(-43)), unchecked((byte)(-107)), 59, 7, 88, unchecked((byte)(-77)), 64, unchecked((byte)(-122)), unchecked((byte)(-84)), 29, unchecked((byte)(-9)), 48, 55, 107, unchecked((byte)(-28)), unchecked((byte)(-120)), unchecked((byte)(-39)), unchecked((byte)(-25)), unchecked((byte)(-119)), unchecked((byte)(-31)), 27, unchecked((byte)(-125)), 73, 76, 63, unchecked((byte)(-8)), unchecked((byte)(-2)), unchecked((byte)(-115)), 83, unchecked((byte)(-86)), unchecked((byte)(-112)), unchecked((byte)(-54)), unchecked((byte)(-40)), unchecked((byte)(-123)), 97, 32, 113, 103, unchecked((byte)(-92)), 45, 43, 9, 91, unchecked((byte)(-53)), unchecked((byte)(-101)), 37, unchecked((byte)(-48)), unchecked((byte)(-66)), unchecked((byte)(-27)), 108, 82, 89, unchecked((byte)(-90)), 116, unchecked((byte)(-46)), unchecked((byte)(-26)), unchecked((byte)(-12)), unchecked((byte)(-76)), unchecked((byte)(-64)), unchecked((byte)(-47)), 102, unchecked((byte)(-81)), unchecked((byte)(-62)), 57, 75, 99, unchecked((byte)(-74)) };
		inversePI = new byte[] { unchecked((byte)(-91)), 45, 50, unchecked((byte)(-113)), 14, 48, 56, unchecked((byte)(-64)), 84, unchecked((byte)(-26)), unchecked((byte)(-98)), 57, 85, 126, 82, unchecked((byte)(-111)), 100, 3, 87, 90, 28, 96, 7, 24, 33, 114, unchecked((byte)(-88)), unchecked((byte)(-47)), 41, unchecked((byte)(-58)), unchecked((byte)(-92)), 63, unchecked((byte)(-32)), 39, unchecked((byte)(-115)), 12, unchecked((byte)(-126)), unchecked((byte)(-22)), unchecked((byte)(-82)), unchecked((byte)(-76)), unchecked((byte)(-102)), 99, 73, unchecked((byte)(-27)), 66, unchecked((byte)(-28)), 21, unchecked((byte)(-73)), unchecked((byte)(-56)), 6, 112, unchecked((byte)(-99)), 65, 117, 25, unchecked((byte)(-55)), unchecked((byte)(-86)), unchecked((byte)(-4)), 77, unchecked((byte)(-65)), 42, 115, unchecked((byte)(-124)), unchecked((byte)(-43)), unchecked((byte)(-61)), unchecked((byte)(-81)), 43, unchecked((byte)(-122)), unchecked((byte)(-89)), unchecked((byte)(-79)), unchecked((byte)(-78)), 91, 70, unchecked((byte)(-45)), unchecked((byte)(-97)), unchecked((byte)(-3)), unchecked((byte)(-44)), 15, unchecked((byte)(-100)), 47, unchecked((byte)(-101)), 67, unchecked((byte)(-17)), unchecked((byte)(-39)), 121, unchecked((byte)(-74)), 83, 127, unchecked((byte)(-63)), unchecked((byte)(-16)), 35, unchecked((byte)(-25)), 37, 94, unchecked((byte)(-75)), 30, unchecked((byte)(-94)), unchecked((byte)(-33)), unchecked((byte)(-90)), unchecked((byte)(-2)), unchecked((byte)(-84)), 34, unchecked((byte)(-7)), unchecked((byte)(-30)), 74, unchecked((byte)(-68)), 53, unchecked((byte)(-54)), unchecked((byte)(-18)), 120, 5, 107, 81, unchecked((byte)(-31)), 89, unchecked((byte)(-93)), unchecked((byte)(-14)), 113, 86, 17, 106, unchecked((byte)(-119)), unchecked((byte)(-108)), 101, unchecked((byte)(-116)), unchecked((byte)(-69)), 119, 60, 123, 40, unchecked((byte)(-85)), unchecked((byte)(-46)), 49, unchecked((byte)(-34)), unchecked((byte)(-60)), 95, unchecked((byte)(-52)), unchecked((byte)(-49)), 118, 44, unchecked((byte)(-72)), unchecked((byte)(-40)), 46, 54, unchecked((byte)(-37)), 105, unchecked((byte)(-77)), 20, unchecked((byte)(-107)), unchecked((byte)(-66)), 98, unchecked((byte)(-95)), 59, 22, 102, unchecked((byte)(-23)), 92, 108, 109, unchecked((byte)(-83)), 55, 97, 75, unchecked((byte)(-71)), unchecked((byte)(-29)), unchecked((byte)(-70)), unchecked((byte)(-15)), unchecked((byte)(-96)), unchecked((byte)(-123)), unchecked((byte)(-125)), unchecked((byte)(-38)), 71, unchecked((byte)(-59)), unchecked((byte)(-80)), 51, unchecked((byte)(-6)), unchecked((byte)(-106)), 111, 110, unchecked((byte)(-62)), unchecked((byte)(-10)), 80, unchecked((byte)(-1)), 93, unchecked((byte)(-87)), unchecked((byte)(-114)), 23, 27, unchecked((byte)(-105)), 125, unchecked((byte)(-20)), 88, unchecked((byte)(-9)), 31, unchecked((byte)(-5)), 124, 9, 13, 122, 103, 69, unchecked((byte)(-121)), unchecked((byte)(-36)), unchecked((byte)(-24)), 79, 29, 78, 4, unchecked((byte)(-21)), unchecked((byte)(-8)), unchecked((byte)(-13)), 62, 61, unchecked((byte)(-67)), unchecked((byte)(-118)), unchecked((byte)(-120)), unchecked((byte)(-35)), unchecked((byte)(-51)), 11, 19, unchecked((byte)(-104)), 2, unchecked((byte)(-109)), unchecked((byte)(-128)), unchecked((byte)(-112)), unchecked((byte)(-48)), 36, 52, unchecked((byte)(-53)), unchecked((byte)(-19)), unchecked((byte)(-12)), unchecked((byte)(-50)), unchecked((byte)(-103)), 16, 68, 64, unchecked((byte)(-110)), 58, 1, 38, 18, 26, 72, 104, unchecked((byte)(-11)), unchecked((byte)(-127)), unchecked((byte)(-117)), unchecked((byte)(-57)), unchecked((byte)(-42)), 32, 10, 8, 0, 76, unchecked((byte)(-41)), 116 };
		lFactors = new byte[] { unchecked((byte)(-108)), 32, unchecked((byte)(-123)), 16, unchecked((byte)(-62)), unchecked((byte)(-64)), 1, unchecked((byte)(-5)), 1, unchecked((byte)(-64)), unchecked((byte)(-62)), 16, unchecked((byte)(-123)), 32, unchecked((byte)(-108)), 1 };
		forwardT0 = Arrays.New<long>(16, 256);
		forwardT1 = Arrays.New<long>(16, 256);
		inverseT0 = Arrays.New<long>(16, 256);
		inverseT1 = Arrays.New<long>(16, 256);
		forwardLST0 = Arrays.New<long>(16, 256);
		forwardLST1 = Arrays.New<long>(16, 256);
		inverseLST0 = Arrays.New<long>(16, 256);
		inverseLST1 = Arrays.New<long>(16, 256);
		{
			byte[][] gfMul = Init_gf256_mul_table();
			for (int i = 0; i < 16; i++) {
				for (int v = 1; v < 256; v++) {
					byte[] block = new byte[16];
					block[i] = (byte)v;
					for (int r = 0; r < 16; r++) {
						RSlow(block, gfMul);
					}
					forwardT0[i][v] = Pack.BigEndianToLong(block, 0);
					forwardT1[i][v] = Pack.BigEndianToLong(block, 8);
					byte[] iblock = new byte[16];
					iblock[i] = (byte)v;
					for (int r = 0; r < 16; r++) {
						InverseRSlow(iblock, gfMul);
					}
					inverseT0[i][v] = Pack.BigEndianToLong(iblock, 0);
					inverseT1[i][v] = Pack.BigEndianToLong(iblock, 8);
				}
			}
			for (int i = 0; i < 16; i++) {
				for (int v = 0; v < 256; v++) {
					forwardLST0[i][v] = forwardT0[i][PI[v] & 0xFF];
					forwardLST1[i][v] = forwardT1[i][PI[v] & 0xFF];
					inverseLST0[i][v] = inverseT0[i][inversePI[v] & 0xFF];
					inverseLST1[i][v] = inverseT1[i][inversePI[v] & 0xFF];
				}
			}
		}
	}

	public Gost3412_2015Engine() {
		Init_();
	}

	private void Init_() {
		SUB_LENGTH = KEY_LENGTH / 2;
	}
}
