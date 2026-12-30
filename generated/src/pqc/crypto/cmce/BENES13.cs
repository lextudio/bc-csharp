namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;

internal partial class Benes13 : Benes {
	public Benes13(int n, int t, int m) : base(n, t, m) {
	}

	/* middle layers of the benes network */
	internal static void LayerIn(ulong[] data, ulong[] bits, int lgs) {
		long[] data_ = ((long[])(object)data);
		long[] bits_ = ((long[])(object)bits);
		int i;
		int j;
		int s;
		int bit_ptr = 0;
		long d;
		s = 1 << lgs;
		for (i = 0; i < 64; i += s * 2) {
			for (j = i; j < i + s; j++) {
				d = (data_[j + 0] ^ data_[j + s]);
				d &= bits_[bit_ptr++];
				data_[j + 0] ^= d;
				data_[j + s] ^= d;
				d = (data_[64 + j + 0] ^ data_[64 + j + s]);
				d &= bits_[bit_ptr++];
				data_[64 + j + 0] ^= d;
				data_[64 + j + s] ^= d;
			}
		}
	}

	/* first and last layers of the benes network */
	internal static void LayerEx(ulong[] data, ulong[] bits, int lgs) {
		long[] data_ = ((long[])(object)data);
		long[] bits_ = ((long[])(object)bits);
		int i;
		int j;
		int s;
		int bit_ptr = 0;
		long d;
		s = 1 << lgs;
		for (i = 0; i < 128; i += s * 2) {
			for (j = i; j < i + s; j++) {
				d = (data_[j + 0] ^ data_[j + s]);
				d &= bits_[bit_ptr++];
				data_[j + 0] ^= d;
				data_[j + s] ^= d;
			}
		}
	}

	/* input: r, sequence of bits to be permuted */
	/*        bits, condition bits of the Benes network */
	/*        rev, 0 for normal application; !0 for inverse */
	/* output: r, permuted bits */
	internal virtual void ApplyBenes(byte[] r, byte[] bits, int rev) {
		int i;
		int iter;
		int inc;
		int r_ptr = 0;
		int bits_ptr = 0;
		//        long[] r_int_v_0 = new long[64];
		//        long[] r_int_v_1 = new long[64];
		//        long[] r_int_h_0 = new long[64];
		//        long[] r_int_h_1 = new long[64];
		long[] r_int_v = new long[128];
		long[] r_int_h = new long[128];
		long[] b_int_v = new long[64];
		long[] b_int_h = new long[64];
		//
		if (rev == 0) {
			bits_ptr = SYS_T * 2 + 40;
			inc = 0;
		}
		else {
			bits_ptr = SYS_T * 2 + 40 + 12288;
			inc = -1024;
		}
		for (i = 0; i < 64; i++) {
			r_int_v[i + 0] = unchecked((long)(Utils.Load8(r, r_ptr + i * 16 + 0)));
			r_int_v[i + 64] = unchecked((long)(Utils.Load8(r, r_ptr + i * 16 + 8)));
		}
		Benes.Transpose64x64((ulong[])(object)(r_int_h), (ulong[])(object)(r_int_v), 0);
		Benes.Transpose64x64((ulong[])(object)(r_int_h), (ulong[])(object)(r_int_v), 64);
		for (iter = 0; iter <= 6; iter++) {
			for (i = 0; i < 64; i++) {
				b_int_v[i] = unchecked((long)(Utils.Load8(bits, bits_ptr)));
				bits_ptr += 8;
			}
			bits_ptr += inc;
			Benes.Transpose64x64((ulong[])(object)(b_int_h), (ulong[])(object)(b_int_v));
			LayerEx((ulong[])(object)(r_int_h), (ulong[])(object)(b_int_h), iter);
		}
		Benes.Transpose64x64((ulong[])(object)(r_int_v), (ulong[])(object)(r_int_h), 0);
		Benes.Transpose64x64((ulong[])(object)(r_int_v), (ulong[])(object)(r_int_h), 64);
		for (iter = 0; iter <= 5; iter++) {
			for (i = 0; i < 64; i++) {
				b_int_v[i] = unchecked((long)(Utils.Load8(bits, bits_ptr)));
				bits_ptr += 8;
			}
			bits_ptr += inc;
			LayerIn((ulong[])(object)(r_int_v), (ulong[])(object)(b_int_v), iter);
		}
		for (iter = 4; iter >= 0; iter--) {
			for (i = 0; i < 64; i++) {
				b_int_v[i] = unchecked((long)(Utils.Load8(bits, bits_ptr)));
				bits_ptr += 8;
			}
			bits_ptr += inc;
			LayerIn((ulong[])(object)(r_int_v), (ulong[])(object)(b_int_v), iter);
		}
		Benes.Transpose64x64((ulong[])(object)(r_int_h), (ulong[])(object)(r_int_v), 0);
		Benes.Transpose64x64((ulong[])(object)(r_int_h), (ulong[])(object)(r_int_v), 64);
		for (iter = 6; iter >= 0; iter--) {
			for (i = 0; i < 64; i++) {
				b_int_v[i] = unchecked((long)(Utils.Load8(bits, bits_ptr)));
				bits_ptr += 8;
			}
			bits_ptr += inc;
			Benes.Transpose64x64((ulong[])(object)(b_int_h), (ulong[])(object)(b_int_v));
			LayerEx((ulong[])(object)(r_int_h), (ulong[])(object)(b_int_h), iter);
		}
		Benes.Transpose64x64((ulong[])(object)(r_int_v), (ulong[])(object)(r_int_h), 0);
		Benes.Transpose64x64((ulong[])(object)(r_int_v), (ulong[])(object)(r_int_h), 64);
		for (i = 0; i < 64; i++) {
			Utils.Store8(r, r_ptr + i * 16 + 0, unchecked((ulong)(r_int_v[0 + i])));
			Utils.Store8(r, r_ptr + i * 16 + 8, unchecked((ulong)(r_int_v[64 + i])));
		}
	}

	/* input: condition bits c */
	/* output: support s */
	public override void SupportGen(ushort[] s, byte[] c) {
		short[] s_ = ((short[])(object)s);
		short a;
		int i;
		int j;
		byte[][] L = Arrays.New<byte>(GFBITS, (1 << GFBITS) / 8);
		for (i = 0; i < GFBITS; i++) {
			for (j = 0; j < (1 << GFBITS) / 8; j++) {
				L[i][j] = 0;
			}
		}
		for (i = 0; i < (1 << GFBITS); i++) {
			a = unchecked((short)(Utils.Bitrev(unchecked((ushort)((short)i)), GFBITS)));
			for (j = 0; j < GFBITS; j++) {
				L[j][i / 8] = unchecked((byte)(L[j][i / 8] | (((a >> j) & 1) << (i % 8))));
			}
		}
		for (j = 0; j < GFBITS; j++) {
			ApplyBenes(L[j], c, 0);
		}
		for (i = 0; i < SYS_N; i++) {
			s_[i] = 0;
			for (j = GFBITS - 1; j >= 0; j--) {
				s_[i] <<= 1;
				s_[i] = unchecked((short)(s_[i] | (((sbyte)L[j][i / 8] >> (i % 8)) & 1)));
			}
		}
	}
}
