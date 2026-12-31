namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>
/// A mutable integer cell standing for the reference implementation's <c>ibz_t</c>: a value and its <c>bitlen</c>
/// bound.
/// </summary>
/// <remarks>
/// The C type is a fixed array of 64-bit limbs in two's complement plus <c>bitlen</c>, a bound on the size of the
/// value that every operation propagates (an addition adds one bit, a product adds the two bounds, an explicit
/// <c>ibz_set_bound</c> truncates). The bound is not the size of the value: the integer sampler draws according to
/// the bound, so the port has to carry it exactly (see <see cref="Mp"/>). <c>v</c> is the value the C limbs hold, read as a
/// signed integer over the <c>NUM_LIMBS(bitlen)</c> limbs in use; <see cref="Mp"/> reproduces the wrap-around of the
/// fixed-width arithmetic where the C code has one.
/// </remarks>
internal sealed partial class Ibz {
	internal BigInteger v;

	internal int bitlen;

	/// <summary><c>ibz_init</c>: 0 with bound 1.</summary>
	internal Ibz() {
		this.v = BigIntegers.Zero;
		this.bitlen = 1;
	}

	internal Ibz(BigInteger v, int bitlen) {
		this.v = v;
		this.bitlen = bitlen;
	}

	/// <summary>A constant of the C tables: they are all non-negative with bound bitsize + 1.</summary>
	internal static Ibz Constant(BigInteger v) {
		return new Ibz(v, v.BitLength() + 1);
	}

	/// <summary>A fresh copy of this cell.</summary>
	internal Ibz Dup() {
		return new Ibz(v, bitlen);
	}

	/// <summary>n fresh cells, each <c>ibz_init</c>.</summary>
	internal static Ibz[] Vec(int n) {
		Ibz[] r = new Ibz[n];
		for (int i = 0; i < n; i++) {
			r[i] = new Ibz();
		}
		return r;
	}

	/// <summary>A rows x cols matrix of fresh cells, each <c>ibz_init</c>.</summary>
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
