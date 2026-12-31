namespace Org.BouncyCastle.Crypto.Kems.Cmce;

using Org.BouncyCastle.Sharpen;

/// <remarks>Deprecated. Now believed unsafe to use - will be removed in a future release.</remarks>
internal partial class Benes12 : Benes {
	public Benes12(int n, int t, int m) : base(n, t, m) {
	}

	/* one layer of the benes network */
	internal static void LayerBenes(long[] data, long[] bits, int lgs) {
		int i;
		int j;
		int s;
		int bit_ptr = 0;
		long d;
		s = 1 << lgs;
		for (i = 0; i < 64; i += s * 2) {
			for (j = i; j < i + s; j++) {
				d = (data[j + 0] ^ data[j + s]);
				d &= bits[bit_ptr++];
				data[j + 0] ^= d;
				data[j + s] ^= d;
			}
		}
	}

	private void Apply_benes(byte[] r, byte[] bits, int rev) {
		int i;
		int cond_ptr;
		int inc;
		int low;
		long[] bs = new long[64];
		long[] cond = new long[64];
		//
		for (i = 0; i < 64; i++) {
			//            bs[i] = Pack.littleEndianToLong(r, i*8);
			bs[i] = Utils.Load8(r, i * 8);
		}
		if (rev == 0) {
			inc = 256;
			cond_ptr = SYS_T * 2 + 40;
		}
		else {
			inc = -256;
			cond_ptr = SYS_T * 2 + 40 + (2 * GFBITS - 2) * 256;
		}
		//
		Benes.Transpose_64x64(bs, bs);
		for (low = 0; low <= 5; low++) {
			for (i = 0; i < 64; i++) {
				cond[i] = Utils.Load4(bits, cond_ptr + i * 4);
				//                cond[i] = Pack.littleEndianToInt(bits, cond_ptr + i*4) & 0xffffffffL;
			}
			Benes.Transpose_64x64(cond, cond);
			LayerBenes(bs, cond, low);
			cond_ptr += inc;
		}
		Benes.Transpose_64x64(bs, bs);
		for (low = 0; low <= 5; low++) {
			for (i = 0; i < 32; i++) {
				cond[i] = Utils.Load8(bits, cond_ptr + i * 8);
				//                cond[i] = Pack.littleEndianToLong(bits, cond_ptr + i*8);
			}
			LayerBenes(bs, cond, low);
			cond_ptr += inc;
		}
		for (low = 4; low >= 0; low--) {
			for (i = 0; i < 32; i++) {
				cond[i] = Utils.Load8(bits, cond_ptr + i * 8);
				//                cond[i] = Pack.littleEndianToLong(bits, cond_ptr + i*8);
			}
			LayerBenes(bs, cond, low);
			cond_ptr += inc;
		}
		Benes.Transpose_64x64(bs, bs);
		for (low = 5; low >= 0; low--) {
			for (i = 0; i < 64; i++) {
				cond[i] = Utils.Load4(bits, cond_ptr + i * 4);
				//                cond[i] = Pack.littleEndianToInt(bits, cond_ptr + i*4) & 0xffffffffL;
			}
			Benes.Transpose_64x64(cond, cond);
			LayerBenes(bs, cond, low);
			cond_ptr += inc;
		}
		Benes.Transpose_64x64(bs, bs);
		//
		for (i = 0; i < 64; i++) {
			Utils.Store8(r, i * 8, bs[i]);
			//            byte[] temp = Pack.longToLittleEndian(bs[i]);
			//            System.arraycopy(temp, 0, r, i * 8, 8);
		}
	}

	// from benes network
	public override void Support_gen(short[] s, byte[] c) {
		short a;
		byte[][] L = Arrays.New<byte>(GFBITS, (1 << GFBITS) / 8);
		for (int i = 0; i < GFBITS; i++) {
			for (int j = 0; j < (1 << GFBITS) / 8; j++) {
				L[i][j] = 0;
			}
		}
		for (int i = 0; i < (1 << GFBITS); i++) {
			a = Utils.Bitrev((short)i, GFBITS);
			//            a = (short) (Utils.rev_bit((short) i) & 0x0fff); // casting to gf
			for (int j = 0; j < GFBITS; j++) {
				L[j][i / 8] = unchecked((byte)(L[j][i / 8] | (((a >> j) & 1) << (i % 8))));
			}
		}
		for (int j = 0; j < GFBITS; j++) {
			Apply_benes(L[j], c, 0);
		}
		for (int i = 0; i < SYS_N; i++) {
			s[i] = 0;
			for (int j = GFBITS - 1; j >= 0; j--) {
				s[i] <<= 1;
				s[i] = unchecked((short)(s[i] | (((sbyte)L[j][i / 8] >> (i % 8)) & 1)));
			}
		}
	}
}
