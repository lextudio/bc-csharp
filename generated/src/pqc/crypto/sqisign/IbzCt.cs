namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// The reference implementation's <c>ibz_t</c> as its constant-time lattice reductions use it: <c>IBZ_NLIMBS</c>
/// 64-bit limbs holding a two's complement value, and the <c>bitlen</c> bound. Only the first
/// <c>NUM_LIMBS(bitlen)</c> limbs belong to the value, read as a signed integer over those limbs; the operations of
/// <see cref="MpCt"/> touch a number of limbs fixed by the public bounds alone. <see cref="Ibz"/> carries the same value as a
/// <c>BigInteger</c> for the code that is not constant time; the lattice reductions convert at their entry points,
/// which is not constant time either.
/// </summary>
internal sealed partial class IbzCt {
	internal readonly long[] limbs;

	internal int bitlen;

	/// <summary><c>ibz_init</c>: 0 with bound 1.</summary>
	internal IbzCt(int nlimbs) {
		this.limbs = new long[nlimbs];
		this.bitlen = 1;
	}

	/// <summary>The cell of x, read as C reads it: the signed value of its <c>NUM_LIMBS(bitlen)</c> limbs.</summary>
	internal static IbzCt From(Ibz x, int nlimbs) {
		IbzCt r = new IbzCt(nlimbs);
		r.Set(x);
		return r;
	}

	/// <summary>Sets this cell to x; not constant time, as it reads a BigInteger.</summary>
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

	/// <summary>The value and bound as an <see cref="Ibz"/>; not constant time.</summary>
	internal Ibz ToIbz() {
		Ibz r = new Ibz();
		CopyTo(r);
		return r;
	}

	/// <summary>Copies the value and bound into x; not constant time.</summary>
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
