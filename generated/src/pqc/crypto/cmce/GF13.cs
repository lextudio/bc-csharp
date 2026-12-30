namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using Interleave = Org.BouncyCastle.Math.Raw.Interleave;

internal sealed partial class GF13 : GF {
	internal GF13() {
	}

	protected internal override void GFMulPoly(int length, int[] poly, ushort[] @out, ushort[] left, ushort[] right, uint[] temp) {
		short[] out_ = ((short[])(object)@out);
		short[] left_ = ((short[])(object)left);
		short[] right_ = ((short[])(object)right);
		int[] temp_ = ((int[])(object)temp);
		temp_[0] = unchecked((int)(GFMulExt(unchecked((ushort)(left_[0])), unchecked((ushort)(right_[0])))));
		for (int i = 1; i < length; i++) {
			temp_[i + i - 1] = 0;
			short left_i = left_[i];
			short right_i = right_[i];
			for (int j = 0; j < i; j++) {
				temp_[i + j] ^= unchecked((int)(GFMulExtPar(unchecked((ushort)(left_i)), unchecked((ushort)(right_[j])), unchecked((ushort)(left_[j])), unchecked((ushort)(right_i)))));
			}
			temp_[i + i] = unchecked((int)(GFMulExt(unchecked((ushort)(left_i)), unchecked((ushort)(right_i)))));
		}
		for (int i = (length - 1) * 2; i >= length; i--) {
			int temp_i = temp_[i];
			for (int j = 0; j < poly.Length; j++) {
				temp_[i - length + poly[j]] ^= temp_i;
			}
		}
		for (int i = 0; i < length; ++i) {
			out_[i] = unchecked((short)(GFReduce(unchecked((uint)(temp_[i])))));
		}
	}

	protected internal override void GFSqrPoly(int length, int[] poly, ushort[] @out, ushort[] input, uint[] temp) {
		short[] out_ = ((short[])(object)@out);
		short[] input_ = ((short[])(object)input);
		int[] temp_ = ((int[])(object)temp);
		temp_[0] = unchecked((int)(GFSqExt(unchecked((ushort)(input_[0])))));
		for (int i = 1; i < length; i++) {
			temp_[i + i - 1] = 0;
			temp_[i + i] = unchecked((int)(GFSqExt(unchecked((ushort)(input_[i])))));
		}
		for (int i = (length - 1) * 2; i >= length; i--) {
			int temp_i = temp_[i];
			for (int j = 0; j < poly.Length; j++) {
				temp_[i - length + poly[j]] ^= temp_i;
			}
		}
		for (int i = 0; i < length; ++i) {
			out_[i] = unchecked((short)(GFReduce(unchecked((uint)(temp_[i])))));
		}
	}

	/* input: field element den, num */
	/* return: (num/den) */
	protected internal override ushort GFFrac(ushort den, ushort num) {
		short den_ = unchecked((short)(den));
		short num_ = unchecked((short)(num));
		short tmp_11;
		short tmp_1111;
		short @out;
		tmp_11 = unchecked((short)(GFSqMul(unchecked((ushort)(den_)), unchecked((ushort)(den_)))));
		// ^11
		tmp_1111 = unchecked((short)(GFSq2Mul(unchecked((ushort)(tmp_11)), unchecked((ushort)(tmp_11)))));
		// ^1111
		@out = unchecked((short)(GFSq2(unchecked((ushort)(tmp_1111)))));
		@out = unchecked((short)(GFSq2Mul(unchecked((ushort)(@out)), unchecked((ushort)(tmp_1111)))));
		// ^11111111
		@out = unchecked((short)(GFSq2(unchecked((ushort)(@out)))));
		@out = unchecked((short)(GFSq2Mul(unchecked((ushort)(@out)), unchecked((ushort)(tmp_1111)))));
		// ^111111111111
		return unchecked((ushort)(unchecked((short)(GFSqMul(unchecked((ushort)(@out)), unchecked((ushort)(num_)))))));
		// ^1111111111110 = ^-1
	}

	protected internal override ushort GFInv(ushort den) {
		short den_ = unchecked((short)(den));
		return unchecked((ushort)(unchecked((short)(GFFrac(unchecked((ushort)(den_)), unchecked((ushort)(unchecked((short)(1)))))))));
	}

	protected internal override ushort GFMul(ushort in0, ushort in1) {
		short in0_ = unchecked((short)(in0));
		short in1_ = unchecked((short)(in1));
		int x = in0_;
		int y = in1_;
		int z = x * (y & 1);
		for (int i = 1; i < 13; i++) {
			z ^= x * (y & (1 << i));
		}
		return unchecked((ushort)(unchecked((short)(GFReduce(unchecked((uint)(z)))))));
	}

	protected internal override uint GFMulExt(ushort in0, ushort in1) {
		short in0_ = unchecked((short)(in0));
		short in1_ = unchecked((short)(in1));
		int x = in0_;
		int y = in1_;
		int z = x * (y & 1);
		for (int i = 1; i < 13; i++) {
			z ^= x * (y & (1 << i));
		}
		return unchecked((uint)(z));
	}

	private uint GFMulExtPar(ushort in0, ushort in1, ushort in2, ushort in3) {
		short in0_ = unchecked((short)(in0));
		short in1_ = unchecked((short)(in1));
		short in2_ = unchecked((short)(in2));
		short in3_ = unchecked((short)(in3));
		int x0 = in0_;
		int y0 = in1_;
		int x1 = in2_;
		int y1 = in3_;
		int z0 = x0 * (y0 & 1);
		int z1 = x1 * (y1 & 1);
		for (int i = 1; i < 13; i++) {
			z0 ^= x0 * (y0 & (1 << i));
			z1 ^= x1 * (y1 & (1 << i));
		}
		return unchecked((uint)(z0 ^ z1));
	}

	protected internal override ushort GFReduce(uint x) {
		int x_ = unchecked((int)(x));
		//        assert (x >>> 26) == 0;
		int u0 = x_ & 0x00001FFF;
		int u1 = x_ >>> 13;
		int t2 = (u1 << 4) ^ (u1 << 3) ^ (u1 << 1);
		int u2 = t2 >>> 13;
		int u3 = t2 & 0x00001FFF;
		int u4 = (u2 << 4) ^ (u2 << 3) ^ (u2 << 1);
		return unchecked((ushort)((short)(u0 ^ u1 ^ u2 ^ u3 ^ u4)));
	}

	protected internal override ushort GFSq(ushort input) {
		short input_ = unchecked((short)(input));
		int z = Interleave.Expand16to32(input_);
		return unchecked((ushort)(unchecked((short)(GFReduce(unchecked((uint)(z)))))));
	}

	protected override uint GFSqExt(ushort input) {
		short input_ = unchecked((short)(input));
		return unchecked((uint)(Interleave.Expand16to32(input_)));
	}

	/* input: field element in */
	/* return: (in^2)^2 */
	private ushort GFSq2(ushort @in) {
		short in_ = unchecked((short)(@in));
		int z1 = Interleave.Expand16to32(in_);
		in_ = unchecked((short)(GFReduce(unchecked((uint)(z1)))));
		int z2 = Interleave.Expand16to32(in_);
		return unchecked((ushort)(unchecked((short)(GFReduce(unchecked((uint)(z2)))))));
	}

	/* input: field element in, m */
	/* return: (in^2)*m */
	private ushort GFSqMul(ushort @in, ushort m) {
		short in_ = unchecked((short)(@in));
		short m_ = unchecked((short)(m));
		long t0 = in_;
		long t1 = m_;
		long x = (t1 << 6) * (t0 & (1 << 6));
		t0 ^= t0 << 7;
		x ^= (t1 << 0) * (t0 & 0x04001);
		x ^= (t1 << 1) * (t0 & 0x08002);
		x ^= (t1 << 2) * (t0 & 0x10004);
		x ^= (t1 << 3) * (t0 & 0x20008);
		x ^= (t1 << 4) * (t0 & 0x40010);
		x ^= (t1 << 5) * (t0 & 0x80020);
		long t;
		t = x & 0x0000001FFC000000L;
		x ^= (t >>> 18) ^ (t >>> 20) ^ (t >>> 24) ^ (t >>> 26);
		return unchecked((ushort)(unchecked((short)(GFReduce(unchecked((uint)((int)x & 0x03FFFFFF)))))));
	}

	/* input: field element in, m */
	/* return: ((in^2)^2)*m */
	private ushort GFSq2Mul(ushort @in, ushort m) {
		short in_ = unchecked((short)(@in));
		short m_ = unchecked((short)(m));
		long t0 = in_;
		long t1 = m_;
		long x = (t1 << 18) * (t0 & (1 << 6));
		t0 ^= t0 << 21;
		x ^= (t1 << 0) * (t0 & (0x010000001L));
		x ^= (t1 << 3) * (t0 & (0x020000002L));
		x ^= (t1 << 6) * (t0 & (0x040000004L));
		x ^= (t1 << 9) * (t0 & (0x080000008L));
		x ^= (t1 << 12) * (t0 & (0x100000010L));
		x ^= (t1 << 15) * (t0 & (0x200000020L));
		long t;
		t = x & 0x1FFFF80000000000L;
		x ^= (t >>> 18) ^ (t >>> 20) ^ (t >>> 24) ^ (t >>> 26);
		t = x & 0x000007FFFC000000L;
		x ^= (t >>> 18) ^ (t >>> 20) ^ (t >>> 24) ^ (t >>> 26);
		return unchecked((ushort)(unchecked((short)(GFReduce(unchecked((uint)((int)x & 0x03FFFFFF)))))));
	}
}
