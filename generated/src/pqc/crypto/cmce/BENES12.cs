namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;

internal partial class Benes12 : Benes {
	public Benes12(int n, int t, int m) : base(n, t, m) {
	}

	/* one layer of the benes network */
	internal static void LayerBenes(ulong[] data, ulong[] bits, int lgs) {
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
			}
		}
	}

	private void ApplyBenes(byte[] r, byte[] bits, int rev) {
		int i;
		int cond_ptr;
		int inc;
		int low;
		long[] bs = new long[64];
		long[] cond = new long[64];
		//
		for (i = 0; i < 64; i++) {
			//            bs[i] = Pack.littleEndianToLong(r, i*8);
			bs[i] = unchecked((long)(Utils.Load8(r, i * 8)));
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
		Benes.Transpose64x64((ulong[])(object)(bs), (ulong[])(object)(bs));
		for (low = 0; low <= 5; low++) {
			for (i = 0; i < 64; i++) {
				cond[i] = unchecked((int)(Utils.Load4(bits, cond_ptr + i * 4)));
				//                cond[i] = Pack.littleEndianToInt(bits, cond_ptr + i*4) & 0xffffffffL;
			}
			Benes.Transpose64x64((ulong[])(object)(cond), (ulong[])(object)(cond));
			LayerBenes((ulong[])(object)(bs), (ulong[])(object)(cond), low);
			cond_ptr += inc;
		}
		Benes.Transpose64x64((ulong[])(object)(bs), (ulong[])(object)(bs));
		for (low = 0; low <= 5; low++) {
			for (i = 0; i < 32; i++) {
				cond[i] = unchecked((long)(Utils.Load8(bits, cond_ptr + i * 8)));
				//                cond[i] = Pack.littleEndianToLong(bits, cond_ptr + i*8);
			}
			LayerBenes((ulong[])(object)(bs), (ulong[])(object)(cond), low);
			cond_ptr += inc;
		}
		for (low = 4; low >= 0; low--) {
			for (i = 0; i < 32; i++) {
				cond[i] = unchecked((long)(Utils.Load8(bits, cond_ptr + i * 8)));
				//                cond[i] = Pack.littleEndianToLong(bits, cond_ptr + i*8);
			}
			LayerBenes((ulong[])(object)(bs), (ulong[])(object)(cond), low);
			cond_ptr += inc;
		}
		Benes.Transpose64x64((ulong[])(object)(bs), (ulong[])(object)(bs));
		for (low = 5; low >= 0; low--) {
			for (i = 0; i < 64; i++) {
				cond[i] = unchecked((int)(Utils.Load4(bits, cond_ptr + i * 4)));
				//                cond[i] = Pack.littleEndianToInt(bits, cond_ptr + i*4) & 0xffffffffL;
			}
			Benes.Transpose64x64((ulong[])(object)(cond), (ulong[])(object)(cond));
			LayerBenes((ulong[])(object)(bs), (ulong[])(object)(cond), low);
			cond_ptr += inc;
		}
		Benes.Transpose64x64((ulong[])(object)(bs), (ulong[])(object)(bs));
		//
		for (i = 0; i < 64; i++) {
			Utils.Store8(r, i * 8, unchecked((ulong)(bs[i])));
			//            byte[] temp = Pack.longToLittleEndian(bs[i]);
			//            System.arraycopy(temp, 0, r, i * 8, 8);
		}
	}

	// from benes network
	public override void SupportGen(ushort[] s, byte[] c) {
		short[] s_ = ((short[])(object)s);
		short a;
		byte[][] L = Arrays.New<byte>(GFBITS, (1 << GFBITS) / 8);
		for (int i = 0; i < GFBITS; i++) {
			for (int j = 0; j < (1 << GFBITS) / 8; j++) {
				L[i][j] = 0;
			}
		}
		for (int i = 0; i < (1 << GFBITS); i++) {
			a = unchecked((short)(Utils.Bitrev(unchecked((ushort)((short)i)), GFBITS)));
			//            a = (short) (Utils.rev_bit((short) i) & 0x0fff); // casting to gf
			for (int j = 0; j < GFBITS; j++) {
				L[j][i / 8] = unchecked((byte)(L[j][i / 8] | (((a >> j) & 1) << (i % 8))));
			}
		}
		for (int j = 0; j < GFBITS; j++) {
			ApplyBenes(L[j], c, 0);
		}
		for (int i = 0; i < SYS_N; i++) {
			s_[i] = 0;
			for (int j = GFBITS - 1; j >= 0; j--) {
				s_[i] <<= 1;
				s_[i] = unchecked((short)(s_[i] | (((sbyte)L[j][i / 8] >> (i % 8)) & 1)));
			}
		}
	}
}
