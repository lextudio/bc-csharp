namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/*
 * A mutable integer cell standing for the reference implementation's {@code ibz_t}: a value and its {@code bitlen}
 * bound.
 * <p>
 * The C type is a fixed array of 64-bit limbs in two's complement plus {@code bitlen}, a bound on the size of the
 * value that every operation propagates (an addition adds one bit, a product adds the two bounds, an explicit
 * {@code ibz_set_bound} truncates). The bound is not the size of the value: the integer sampler draws according to
 * the bound, so the port has to carry it exactly (see {@link Mp}). {@link #v} is the value the C limbs hold, read as a
 * signed integer over the {@code NUM_LIMBS(bitlen)} limbs in use; {@link Mp} reproduces the wrap-around of the
 * fixed-width arithmetic where the C code has one.
 * </p>
 */
internal sealed partial class Ibz {
	internal BigInteger v;

	internal int bitlen;

	/* {@code ibz_init}: 0 with bound 1. */
	internal Ibz() {
		this.v = BigIntegers.Zero;
		this.bitlen = 1;
	}

	internal Ibz(BigInteger v, int bitlen) {
		this.v = v;
		this.bitlen = bitlen;
	}

	/* A constant of the C tables: they are all non-negative with bound bitsize + 1. */
	internal static Ibz Constant(BigInteger v) {
		return new Ibz(v, v.BitLength() + 1);
	}

	/* A fresh copy of this cell. */
	internal Ibz Dup() {
		return new Ibz(v, bitlen);
	}

	/* n fresh cells, each {@code ibz_init}. */
	internal static Ibz[] Vec(int n) {
		Ibz[] r = new Ibz[n];
		for (int i = 0; i < n; i++) {
			r[i] = new Ibz();
		}
		return r;
	}

	/* A rows x cols matrix of fresh cells, each {@code ibz_init}. */
	internal static Ibz[][] Mat(int rows, int cols) {
		Ibz[][] r = new Ibz[rows][];
		for (int i = 0; i < rows; i++) {
			r[i] = Vec(cols);
		}
		return r;
	}

	public override string ToString() {
		return v.ToString(16) + "/" + bitlen;
	}
}
