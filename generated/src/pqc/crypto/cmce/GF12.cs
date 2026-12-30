namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using Interleave = Org.BouncyCastle.Math.Raw.Interleave;

internal sealed partial class GF12 : GF {
	internal GF12() {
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
			for (int j = 0; j < poly.Length - 1; j++) {
				temp_[i - length + poly[j]] ^= temp_i;
			}
			{
				// NOTE: Safe because gf_reduce allows up to 24 bits, but gf_mul_ext(_par) only produces 23.
				temp_[i - length] ^= temp_i << 1;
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
			for (int j = 0; j < poly.Length - 1; j++) {
				temp_[i - length + poly[j]] ^= temp_i;
			}
			{
				// NOTE: Safe because gf_reduce allows up to 24 bits, but gf_sq_ext only produces 23.
				temp_[i - length] ^= temp_i << 1;
			}
		}
		for (int i = 0; i < length; ++i) {
			out_[i] = unchecked((short)(GFReduce(unchecked((uint)(temp_[i])))));
		}
	}

	protected internal override ushort GFFrac(ushort den, ushort num) {
		short den_ = unchecked((short)(den));
		short num_ = unchecked((short)(num));
		return unchecked((ushort)(unchecked((short)(GFMul(unchecked((ushort)(unchecked((short)(GFInv(unchecked((ushort)(den_))))))), unchecked((ushort)(num_)))))));
	}

	protected internal override ushort GFInv(ushort input) {
		short input_ = unchecked((short)(input));
		short tmp_11;
		short tmp_1111;
		short @out = input_;
		@out = unchecked((short)(GFSq(unchecked((ushort)(@out)))));
		tmp_11 = unchecked((short)(GFMul(unchecked((ushort)(@out)), unchecked((ushort)(input_)))));
		// 11
		@out = unchecked((short)(GFSq(unchecked((ushort)(tmp_11)))));
		@out = unchecked((short)(GFSq(unchecked((ushort)(@out)))));
		tmp_1111 = unchecked((short)(GFMul(unchecked((ushort)(@out)), unchecked((ushort)(tmp_11)))));
		// 1111
		@out = unchecked((short)(GFSq(unchecked((ushort)(tmp_1111)))));
		@out = unchecked((short)(GFSq(unchecked((ushort)(@out)))));
		@out = unchecked((short)(GFSq(unchecked((ushort)(@out)))));
		@out = unchecked((short)(GFSq(unchecked((ushort)(@out)))));
		@out = unchecked((short)(GFMul(unchecked((ushort)(@out)), unchecked((ushort)(tmp_1111)))));
		// 11111111
		@out = unchecked((short)(GFSq(unchecked((ushort)(@out)))));
		@out = unchecked((short)(GFSq(unchecked((ushort)(@out)))));
		@out = unchecked((short)(GFMul(unchecked((ushort)(@out)), unchecked((ushort)(tmp_11)))));
		// 1111111111
		@out = unchecked((short)(GFSq(unchecked((ushort)(@out)))));
		@out = unchecked((short)(GFMul(unchecked((ushort)(@out)), unchecked((ushort)(input_)))));
		// 11111111111
		return unchecked((ushort)(unchecked((short)(GFSq(unchecked((ushort)(@out)))))));
		// 111111111110
	}

	protected internal override ushort GFMul(ushort left, ushort right) {
		short left_ = unchecked((short)(left));
		short right_ = unchecked((short)(right));
		int x = left_;
		int y = right_;
		int z = x * (y & 1);
		for (int i = 1; i < 12; i++) {
			z ^= x * (y & (1 << i));
		}
		return unchecked((ushort)(unchecked((short)(GFReduce(unchecked((uint)(z)))))));
	}

	protected internal override uint GFMulExt(ushort left, ushort right) {
		short left_ = unchecked((short)(left));
		short right_ = unchecked((short)(right));
		int x = left_;
		int y = right_;
		int z = x * (y & 1);
		for (int i = 1; i < 12; i++) {
			z ^= x * (y & (1 << i));
		}
		return unchecked((uint)(z));
	}

	private uint GFMulExtPar(ushort left0, ushort right0, ushort left1, ushort right1) {
		short left0_ = unchecked((short)(left0));
		short right0_ = unchecked((short)(right0));
		short left1_ = unchecked((short)(left1));
		short right1_ = unchecked((short)(right1));
		int x0 = left0_;
		int y0 = right0_;
		int x1 = left1_;
		int y1 = right1_;
		int z0 = x0 * (y0 & 1);
		int z1 = x1 * (y1 & 1);
		for (int i = 1; i < 12; i++) {
			z0 ^= x0 * (y0 & (1 << i));
			z1 ^= x1 * (y1 & (1 << i));
		}
		return unchecked((uint)(z0 ^ z1));
	}

	protected internal override ushort GFReduce(uint x) {
		int x_ = unchecked((int)(x));
		//        assert (x >>> 24) == 0;
		int u0 = x_ & 0x00000FFF;
		int u1 = x_ >>> 12;
		int u2 = (x_ & 0x001FF000) >>> 9;
		int u3 = (x_ & 0x00E00000) >>> 18;
		int u4 = x_ >>> 21;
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
}
