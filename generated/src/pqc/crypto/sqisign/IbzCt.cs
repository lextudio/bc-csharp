namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * The reference implementation's {@code ibz_t} as its constant-time lattice reductions use it: {@code IBZ_NLIMBS}
 * 64-bit limbs holding a two's complement value, and the {@code bitlen} bound. Only the first
 * {@code NUM_LIMBS(bitlen)} limbs belong to the value, read as a signed integer over those limbs; the operations of
 * {@link MpCt} touch a number of limbs fixed by the public bounds alone. {@link Ibz} carries the same value as a
 * {@link BigInteger} for the code that is not constant time; the lattice reductions convert at their entry points,
 * which is not constant time either.
 */
internal sealed partial class IbzCt {
	internal readonly long[] limbs;

	internal int bitlen;

	/* {@code ibz_init}: 0 with bound 1. */
	internal IbzCt(int nlimbs) {
		this.limbs = new long[nlimbs];
		this.bitlen = 1;
	}

	/* The cell of x, read as C reads it: the signed value of its {@code NUM_LIMBS(bitlen)} limbs. */
	internal static IbzCt From(Ibz x, int nlimbs) {
		IbzCt r = new IbzCt(nlimbs);
		r.Set(x);
		return r;
	}

	/* Sets this cell to x; not constant time, as it reads a BigInteger. */
	internal void Set(Ibz x) {
		int n = MpCt.NumLimbs(x.bitlen);
		BigInteger v = x.v;
		for (int i = 0; i < n; i++) {
			limbs[i] = v.LongValue();
			v = v.ShiftRight(64);
		}
		for (int i = n; i < limbs.Length; i++) {
			limbs[i] = 0;
		}
		bitlen = x.bitlen;
	}

	/* The value and bound as an {@link Ibz}; not constant time. */
	internal Ibz ToIbz() {
		Ibz r = new Ibz();
		CopyTo(r);
		return r;
	}

	/* Copies the value and bound into x; not constant time. */
	internal void CopyTo(Ibz x) {
		int n = MpCt.NumLimbs(bitlen);
		byte[] be = new byte[8 * n];
		for (int i = 0; i < n; i++) {
			long w = limbs[n - 1 - i];
			for (int j = 0; j < 8; j++) {
				be[8 * i + j] = (byte)(w >>> (56 - 8 * j));
			}
		}
		x.v = new BigInteger(be);
		x.bitlen = bitlen;
		Arrays.Fill(be, unchecked((byte)(0)));
	}
}
