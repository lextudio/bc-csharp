namespace Org.BouncyCastle.Crypto.Kems.Cmce;

using Org.BouncyCastle.Sharpen;

/// <remarks>Deprecated. Now believed unsafe to use - will be removed in a future release.</remarks>
internal abstract partial class GF {
	internal GF() {
	}

	internal short Gf_iszero(short a) {
		return (short)((a - 1) >> 31);
	}

	protected internal abstract void Gf_mul_poly(int length, int[] poly, short[] @out, short[] left, short[] right, int[] temp);

	protected internal abstract void Gf_sqr_poly(int length, int[] poly, short[] @out, short[] input, int[] temp);

	protected internal abstract short Gf_frac(short den, short num);

	protected internal abstract short Gf_inv(short input);

	protected internal abstract short Gf_mul(short left, short right);

	protected internal abstract int Gf_mul_ext(short left, short right);

	protected internal abstract short Gf_reduce(int input);

	protected internal abstract short Gf_sq(short input);

	protected abstract int Gf_sq_ext(short input);
}
