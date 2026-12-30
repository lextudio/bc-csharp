namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Interleave = Org.BouncyCastle.Math.Raw.Interleave;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class BikeRing {
	private const int PERMUTATION_CUTOFF = 64;

	private readonly int m_bits;

	private readonly int m_size;

	private readonly int sizeExt;

	private readonly Map<int?, int?> halfPowers = new HashMap<int?, int?>();

	internal BikeRing(int r) {
		if ((r & unchecked((int)0xFFFF0001)) != 1) {
			throw new System.ArgumentException();
		}
		m_bits = r;
		m_size = (r + 63) >>> 6;
		sizeExt = m_size * 2;
		GenerateHalfPowersInv(halfPowers, r);
	}

	internal virtual void Add(ulong[] x, ulong[] y, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < m_size; ++i) {
			z_[i] = x_[i] ^ y_[i];
		}
	}

	internal virtual void AddTo(ulong[] x, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < m_size; ++i) {
			z_[i] ^= x_[i];
		}
	}

	internal virtual void Copy(ulong[] x, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < m_size; ++i) {
			z_[i] = x_[i];
		}
	}

	internal virtual ulong[] Create() {
		return (ulong[])(object)(new long[m_size]);
	}

	internal virtual long[] CreateExt() {
		return new long[sizeExt];
	}

	internal virtual void DecodeBytes(byte[] bs, ulong[] z) {
		long[] z_ = ((long[])(object)z);
		int partialBits = m_bits & 63;
		Pack.LittleEndianToLong(bs, 0, z_, 0, m_size - 1);
		byte[] last = new byte[8];
		JavaSystem.Arraycopy(bs, (m_size - 1) << 3, last, 0, (partialBits + 7) >>> 3);
		z_[m_size - 1] = Pack.LittleEndianToLong(last, 0);
		//        assert (z[Size - 1] >> partialBits) == 0L;
	}

	internal virtual byte[] EncodeBitsTransposed(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		byte[] bs = new byte[m_bits];
		bs[0] = (byte)(x_[0] & 1L);
		for (int i = 1; i < m_bits; ++i) {
			bs[m_bits - i] = (byte)((x_[i >>> 6] >>> (i & 63)) & 1L);
		}
		return bs;
	}

	internal virtual void EncodeBytes(ulong[] x, byte[] bs) {
		long[] x_ = ((long[])(object)x);
		int partialBits = m_bits & 63;
		//        assert (x[size - 1] >>> partialBits) == 0L;
		Pack.LongToLittleEndian(x_, 0, m_size - 1, bs, 0);
		byte[] last = new byte[8];
		Pack.LongToLittleEndian(x_[m_size - 1], last, 0);
		JavaSystem.Arraycopy(last, 0, bs, (m_size - 1) << 3, (partialBits + 7) >>> 3);
	}

	internal virtual void Inv(ulong[] a, ulong[] z) {
		long[] a_ = ((long[])(object)a);
		long[] z_ = ((long[])(object)z);
		long[] f = ((long[])(object)Create());
		long[] g = ((long[])(object)Create());
		long[] t = ((long[])(object)Create());
		Copy((ulong[])(object)(a_), (ulong[])(object)(f));
		Copy((ulong[])(object)(a_), (ulong[])(object)(t));
		int rSub2 = m_bits - 2;
		int bits = Integers.BitLength(rSub2);
		for (int i = 1; i < bits; ++i) {
			SquareN((ulong[])(object)(f), 1 << (i - 1), (ulong[])(object)(g));
			Multiply((ulong[])(object)(f), (ulong[])(object)(g), (ulong[])(object)(f));
			if ((rSub2 & (1 << i)) != 0) {
				int n = rSub2 & ((1 << i) - 1);
				SquareN((ulong[])(object)(f), n, (ulong[])(object)(g));
				Multiply((ulong[])(object)(t), (ulong[])(object)(g), (ulong[])(object)(t));
			}
		}
		Square((ulong[])(object)(t), (ulong[])(object)(z_));
	}

	internal virtual void Multiply(ulong[] x, ulong[] y, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		long[] z_ = ((long[])(object)z);
		long[] tt = CreateExt();
		ImplMultiplyAcc(x_, y_, tt);
		Reduce(tt, z_);
	}

	internal virtual void Reduce(long[] tt, long[] z) {
		int partialBits = m_bits & 63;
		int excessBits = 64 - partialBits;
		long partialMask = -1L >>> excessBits;
		//        long c =
		Nat.ShiftUpBits64(m_size, (ulong[])(object)(tt), m_size, excessBits, unchecked((ulong)(tt[m_size - 1])), (ulong[])(object)(z), 0);
		//        assert c == 0L;
		AddTo((ulong[])(object)(tt), (ulong[])(object)(z));
		z[m_size - 1] &= partialMask;
	}

	internal virtual int Size {
		get {
			return m_size;
		}
	}

	internal virtual int GetSizeExt() {
		return sizeExt;
	}

	internal virtual void Square(ulong[] x, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		long[] tt = CreateExt();
		ImplSquare(x_, tt);
		Reduce(tt, z_);
	}

	internal virtual void SquareN(ulong[] x, int n, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		//        assert n > 0;
		/*
		 * In these polynomial rings, 'squareN' for some 'n' is equivalent to a fixed permutation of the
		 * coefficients. Calls to 'inv' generate calls to 'squareN' with a predictable sequence of 'n' values.
		 * For such 'n' above some cutoff value, we precalculate a small constant and then apply the permutation in
		 * place of explicit squaring for that 'n'.
		 */
		if (n >= PERMUTATION_CUTOFF) {
			ImplPermute(x_, n, z_);
			return;
		}
		long[] tt = CreateExt();
		ImplSquare(x_, tt);
		Reduce(tt, z_);
		while (--n > 0) {
			ImplSquare(z_, tt);
			Reduce(tt, z_);
		}
	}

	private static int ImplModAdd(int m, int x, int y) {
		int t = x + y - m;
		return t + ((t >> 31) & m);
	}

	protected virtual void ImplMultiplyAcc(long[] x, long[] y, long[] zz) {
		// TODO Karatsuba/Toom-Cook at larger sizes
		// Arbitrary-degree Karatsuba
		{
			long[] u = new long[16];
			for (int i = 0; i < m_size; ++i) {
				ImplMulwAcc(u, x[i], y[i], zz, i << 1);
			}
			long v0 = zz[0];
			long v1 = zz[1];
			for (int i = 1; i < m_size; ++i) {
				v0 ^= zz[i << 1];
				zz[i] = v0 ^ v1;
				v1 ^= zz[(i << 1) + 1];
			}
			long w = v0 ^ v1;
			for (int i = 0; i < m_size; ++i) {
				zz[m_size + i] = zz[i] ^ w;
			}
			int last = m_size - 1;
			for (int zPos = 1; zPos < (last * 2); ++zPos) {
				int hi = JavaMath.Min(last, zPos);
				int lo = zPos - hi;
				while (lo < hi) {
					ImplMulwAcc(u, x[lo] ^ x[hi], y[lo] ^ y[hi], zz, zPos);
					++lo;
					--hi;
				}
			}
		}
	}

	private void ImplPermute(long[] x, int n, long[] z) {
		int r = m_bits;
		int pow_1 = ((int?)halfPowers.Get(Integers.ValueOf(n))).IntValue();
		int pow_2 = ImplModAdd(r, pow_1, pow_1);
		int pow_4 = ImplModAdd(r, pow_2, pow_2);
		int pow_8 = ImplModAdd(r, pow_4, pow_4);
		int p0 = r - pow_8;
		int p1 = ImplModAdd(r, p0, pow_1);
		int p2 = ImplModAdd(r, p0, pow_2);
		int p3 = ImplModAdd(r, p1, pow_2);
		int p4 = ImplModAdd(r, p0, pow_4);
		int p5 = ImplModAdd(r, p1, pow_4);
		int p6 = ImplModAdd(r, p2, pow_4);
		int p7 = ImplModAdd(r, p3, pow_4);
		for (int i = 0; i < m_size; ++i) {
			long z_i = 0;
			for (int j = 0; j < 64; j += 8) {
				p0 = ImplModAdd(r, p0, pow_8);
				p1 = ImplModAdd(r, p1, pow_8);
				p2 = ImplModAdd(r, p2, pow_8);
				p3 = ImplModAdd(r, p3, pow_8);
				p4 = ImplModAdd(r, p4, pow_8);
				p5 = ImplModAdd(r, p5, pow_8);
				p6 = ImplModAdd(r, p6, pow_8);
				p7 = ImplModAdd(r, p7, pow_8);
				z_i |= ((x[p0 >>> 6] >>> p0) & 1L) << (j + 0);
				z_i |= ((x[p1 >>> 6] >>> p1) & 1L) << (j + 1);
				z_i |= ((x[p2 >>> 6] >>> p2) & 1L) << (j + 2);
				z_i |= ((x[p3 >>> 6] >>> p3) & 1L) << (j + 3);
				z_i |= ((x[p4 >>> 6] >>> p4) & 1L) << (j + 4);
				z_i |= ((x[p5 >>> 6] >>> p5) & 1L) << (j + 5);
				z_i |= ((x[p6 >>> 6] >>> p6) & 1L) << (j + 6);
				z_i |= ((x[p7 >>> 6] >>> p7) & 1L) << (j + 7);
			}
			z[i] = z_i;
		}
		z[m_size - 1] &= -1L >>> -r;
	}

	private static int GenerateHalfPower(int r, int r32, int n) {
		int p = 1;
		int k = n;
		while (k >= 32) {
			int y = r32 * p;
			long t = (y & 0xFFFFFFFFL) * r;
			long u = t + p;
			//            assert (int)u == 0;
			p = (int)(u >>> 32);
			k -= 32;
		}
		if (k > 0) {
			int mk = -1 >>> -k;
			int y = (r32 * p) & mk;
			long t = (y & 0xFFFFFFFFL) * r;
			long u = t + p;
			//            assert ((int)u & mk) == 0;
			p = (int)(u >>> k);
		}
		return p;
	}

	private static void GenerateHalfPowersInv(Map<int?, int?> halfPowers, int r) {
		int rSub2 = r - 2;
		int bits = Integers.BitLength(rSub2);
		int r32 = unchecked((int)(Mod.Inverse32(unchecked((uint)(-r)))));
		for (int i = 1; i < bits; ++i) {
			int m = 1 << (i - 1);
			if (m >= PERMUTATION_CUTOFF && !halfPowers.ContainsKey(Integers.ValueOf(m))) {
				halfPowers.Put(Integers.ValueOf(m), Integers.ValueOf(GenerateHalfPower(r, r32, m)));
			}
			if ((rSub2 & (1 << i)) != 0) {
				int n = rSub2 & ((1 << i) - 1);
				if (n >= PERMUTATION_CUTOFF && !halfPowers.ContainsKey(Integers.ValueOf(n))) {
					halfPowers.Put(Integers.ValueOf(n), Integers.ValueOf(GenerateHalfPower(r, r32, n)));
				}
			}
		}
	}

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

	private void ImplSquare(long[] x, long[] zz) {
		Interleave.Expand64To128((ulong[])(object)(x), 0, m_size, (ulong[])(object)(zz), 0);
	}
}
