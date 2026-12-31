namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class GF2x {
	private readonly int m_bits;

	private readonly int m_size;

	private readonly int sizeExt;

	internal GF2x(int n) {
		if ((n & unchecked((int)0xFFFF0001)) != 1) {
			throw new System.ArgumentException();
		}
		m_bits = n;
		m_size = Utils.GetByte64SizeFromBitSize(n);
		sizeExt = m_size * 2;
	}

	internal virtual void AddTo(ulong[] x, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		Nat.XorTo64(m_size, (ulong[])(object)(x_), (ulong[])(object)(z_));
	}

	internal virtual void Clear(long[] z) {
		Nat.Zero64(m_size, (ulong[])(object)(z));
	}

	internal virtual long[] Create() {
		return new long[m_size];
	}

	internal virtual long[] CreateExt() {
		return new long[sizeExt];
	}

	internal virtual long EqualTo(long[] x, long[] y) {
		return Nat.EqualTo64(m_size, x, y);
	}

	/// <summary>Sets <c>z = x * y</c> in GF(2)[X] / (X^n - 1); <c>z</c> may be either operand.</summary>
	/// <remarks>
	/// The operands are not treated alike: the word multiply builds a table from <c>y</c> and indexes it with
	/// <c>x</c>, so memory access depends on <c>x</c> but not on <c>y</c>. A secret operand must be passed as
	/// <c>y</c>, with a public one as <c>x</c>.
	/// </remarks>
	internal virtual void Mul(long[] x, long[] y, long[] z) {
		long[] tt = CreateExt();
		long[] tmp = new long[m_size << 4];
		Karatsuba(m_size, x, 0, y, 0, tt, 0, tmp, 0);
		Reduce(tt, z);
	}

	internal virtual void Random(Shake256RandomGenerator generator, long[] z) {
		byte[] tmp = new byte[m_size << 3];
		generator.XofGetBytes(tmp, Utils.GetByteSizeFromBitSize(m_bits));
		Pack.LittleEndianToLong(tmp, 0, z);
		z[m_size - 1] &= (1L << (m_bits & 63)) - 1L;
	}

	/// <summary>
	/// The base multiplication used by <c>karatsuba(int, long[], int, long[], int, long[], int, long[], int)</c> once
	/// the lengths become small.
	/// </summary>
	/// <remarks>
	/// This method computes <c>zz = x * y</c>, where <c>x</c> and <c>y</c> are
	/// polynomials over GF(2), each represented as <c>len</c> 64-bit words. The result
	/// is stored in <c>zz</c> as <c>2 * len</c> 64-bit words.
	/// </remarks>
	private static void BaseMul(int len, long[] x, int xOff, long[] y, int yOff, long[] zz, int zzOff) {
		int lenExt = len * 2;
		Arrays.Fill(zz, zzOff, zzOff + lenExt, 0L);
		// Arbitrary-degree Karatsuba
		long[] u = new long[16];
		for (int i = 0; i < len; ++i) {
			ImplMulwAcc(u, x[xOff + i], y[yOff + i], zz, zzOff + (i << 1));
		}
		long v0 = zz[zzOff];
		long v1 = zz[zzOff + 1];
		for (int i = 1; i < len; ++i) {
			v0 ^= zz[zzOff + (i << 1)];
			zz[zzOff + i] = v0 ^ v1;
			v1 ^= zz[zzOff + (i << 1) + 1];
		}
		Nat.Xor64(len, (ulong[])(object)(zz), zzOff, unchecked((ulong)(v0 ^ v1)), (ulong[])(object)(zz), zzOff + len);
		int last = len - 1;
		for (int zPos = 1; zPos < (last * 2); ++zPos) {
			int hi = JavaMath.Min(last, zPos);
			int lo = zPos - hi;
			while (lo < hi) {
				ImplMulwAcc(u, x[xOff + lo] ^ x[xOff + hi], y[yOff + lo] ^ y[yOff + hi], zz, zzOff + zPos);
				++lo;
				--hi;
			}
		}
	}

	/// <summary>Performs Karatsuba multiplication over GF(2) using a caller-supplied temporary buffer.</summary>
	/// <remarks>
	/// If <c>len &lt; 12</c>, this method falls back to
	/// <c>baseMul(int, long[], int, long[], int, long[], int)</c>. Otherwise, the operands are split
	/// (approximately) in half and the algorithm is applied recursively.
	/// </remarks>
	private void Karatsuba(int len, long[] x, int xOff, long[] y, int yOff, long[] zz, int zzOff, long[] tmp, int tmpOff) {
		int cutoff = 12;
		if (len < cutoff) {
			BaseMul(len, x, xOff, y, yOff, zz, zzOff);
			return;
		}
		// NB: This only works for n > 4
		//        assert len > 4;
		int m = len >> 1;
		int n1 = len - m;
		int nx2 = len << 1;
		int mx2 = m << 1;
		int n1x2 = n1 << 1;
		int z2Offset = tmpOff + nx2;
		int zMidOffset = z2Offset + nx2;
		int taOffset = zMidOffset + nx2;
		int tbOffset = taOffset + len;
		int childBufferOffset = tmpOff + (len << 3);
		Karatsuba(m, x, xOff, y, yOff, tmp, tmpOff, tmp, childBufferOffset);
		Karatsuba(n1, x, xOff + m, y, yOff + m, tmp, z2Offset, tmp, childBufferOffset);
		for (int i = 0; i < n1; i++) {
			long loa = (i < m) ? x[xOff + i] : 0;
			long lob = (i < m) ? y[yOff + i] : 0;
			tmp[taOffset + i] = loa ^ x[xOff + m + i];
			tmp[tbOffset + i] = lob ^ y[yOff + m + i];
		}
		Karatsuba(n1, tmp, taOffset, tmp, tbOffset, tmp, zMidOffset, tmp, childBufferOffset);
		JavaSystem.Arraycopy(tmp, tmpOff, zz, zzOff, mx2);
		JavaSystem.Arraycopy(tmp, z2Offset, zz, zzOff + mx2, n1x2);
		for (int i = 0; i < 2 * n1; i++) {
			long z0i = (i < mx2) ? tmp[tmpOff + i] : 0;
			long z2i = (i < n1x2) ? tmp[z2Offset + i] : 0;
			zz[zzOff + m + i] ^= tmp[zMidOffset + i] ^ z0i ^ z2i;
		}
	}

	/// <summary>Reduces a polynomial modulo <c>X^n - 1</c>.</summary>
	private void Reduce(long[] tt, long[] z) {
		int partialBits = m_bits & 63;
		int excessBits = 64 - partialBits;
		long partialMask = -1L >>> excessBits;
		//        long c =
		Nat.ShiftUpBits64(m_size, (ulong[])(object)(tt), m_size, excessBits, unchecked((ulong)(tt[m_size - 1])), (ulong[])(object)(z), 0);
		//        assert c == 0L;
		AddTo((ulong[])(object)(tt), (ulong[])(object)(z));
		z[m_size - 1] &= partialMask;
	}

	/// <summary>
	/// Carryless multiply of x and y, accumulating the result at z[zOff..zOff + 1], using u as a temporary buffer.
	/// </summary>
	private static void ImplMulwAcc(long[] u, long x, long y, long[] z, int zOff) {
		long h = 0;
		long m = x;
		long n = y;
		//      u[0] = 0;
		u[1] = y;
		for (int i = 2; i < 16; i += 2) {
			u[i] = u[i >>> 1] << 1;
			u[i + 1] = u[i] ^ y;
			// Interleave "repair" steps here for performance
			m = (m & unchecked((long)0xFEFEFEFEFEFEFEFEUL)) >>> 1;
			h ^= m & (n >> 63);
			n <<= 1;
		}
		int j = (int)x;
		long g;
		long l = u[j & 15] ^ u[(j >>> 4) & 15] << 4;
		int k = 56;
		do {
			j = (int)(x >>> k);
			g = u[j & 15] ^ u[(j >>> 4) & 15] << 4;
			l ^= (g << k);
			h ^= (g >>> -k);
		} while ((k -= 8) > 0);
		//        assert h >>> 63 == 0;
		z[zOff] ^= l;
		z[zOff + 1] ^= h;
	}
}
