namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>BigInteger utilities.</summary>
public sealed partial class BigIntegers {
	public static readonly BigInteger Zero = BigInteger.ValueOf(0);

	public static readonly BigInteger One = BigInteger.ValueOf(1);

	public static readonly BigInteger Two = BigInteger.ValueOf(2);

	public static readonly BigInteger Three = BigInteger.ValueOf(3);

	private const int MAX_ITERATIONS = 1000;

	// Hexadecimal value of the product of the 132 smallest odd primes from 3 to 751. SP 800-89 requires that an RSA
	// modulus have no factors smaller than 752; its example value r omits 751.
	private static readonly BigInteger SMALL_PRIMES_PRODUCT = new BigInteger("17b15f270460ec0c572736ed1a6c0e2486bfbba511125e2b3aea2eb072d86b322" + "244d85a1b287f5ec78edba5336836bc85c4eb7751f354aec8934acad6b94d6c02" + "6bdb5b93c297f050b377d12fee9b82210a0a84d8175a1448716b55514bbf26c48" + "33eb233d324f7912b95e2238c0bf9486271161eb6cd2d655fc43093333ef4e3e1", 16);

	//    private static final int SMALL_PRIMES_MAX = 751;
	/// <summary>Return the passed in value as an unsigned byte array.</summary>
	/// <param name="value">the value to be converted.</param>
	/// <returns>a byte array without a leading zero byte if present in the signed encoding.</returns>
	public static byte[] AsUnsignedByteArray(BigInteger value) {
		byte[] bytes = value.ToByteArray();
		if (bytes[0] == 0 && bytes.Length != 1) {
			byte[] tmp = new byte[bytes.Length - 1];
			JavaSystem.Arraycopy(bytes, 1, tmp, 0, tmp.Length);
			return tmp;
		}
		return bytes;
	}

	/// <summary>
	/// Return the passed in value as an unsigned byte array of the specified length, padded with
	/// leading zeros as necessary..
	/// </summary>
	/// <param name="length">the fixed length of the result</param>
	/// <param name="value">the value to be converted.</param>
	/// <returns>a byte array padded to a fixed length with leading zeros.</returns>
	public static byte[] AsUnsignedByteArray(int length, BigInteger value) {
		byte[] bytes = value.ToByteArray();
		if (bytes.Length == length) {
			return bytes;
		}
		int start = (bytes[0] == 0 && bytes.Length != 1) ? 1 : 0;
		int count = bytes.Length - start;
		if (count > length) {
			throw new System.ArgumentException("standard length exceeded for value");
		}
		byte[] tmp = new byte[length];
		JavaSystem.Arraycopy(bytes, start, tmp, tmp.Length - count, count);
		return tmp;
	}

	/// <summary>
	/// Write the passed in value as unsigned bytes to the specified buffer range, padded with
	/// leading zeros as necessary.
	/// </summary>
	/// <param name="value">the value to be converted.</param>
	/// <param name="buf">the buffer to which the value is written.</param>
	/// <param name="off">the start offset in array <c>buf</c> at which the data is written.</param>
	/// <param name="len">the fixed length of data written (possibly padded with leading zeros).</param>
	public static void AsUnsignedByteArray(BigInteger value, byte[] buf, int off, int len) {
		byte[] bytes = value.ToByteArray();
		if (bytes.Length == len) {
			JavaSystem.Arraycopy(bytes, 0, buf, off, len);
			return;
		}
		int start = (bytes[0] == 0 && bytes.Length != 1) ? 1 : 0;
		int count = bytes.Length - start;
		if (count > len) {
			throw new System.ArgumentException("standard length exceeded for value");
		}
		int padLen = len - count;
		Arrays.Fill(buf, off, off + padLen, unchecked((byte)(0x00)));
		JavaSystem.Arraycopy(bytes, start, buf, off + padLen, count);
	}

	/// <summary>Return a random BigInteger not less than 'min' and not greater than 'max'</summary>
	/// <param name="min">the least value that may be generated</param>
	/// <param name="max">the greatest value that may be generated</param>
	/// <param name="random">the source of randomness</param>
	/// <returns>a random BigInteger value in the range [min,max]</returns>
	public static BigInteger CreateRandomInRange(BigInteger min, BigInteger max, SecureRandom random) {
		int cmp = min.CompareTo(max);
		if (cmp >= 0) {
			if (cmp > 0) {
				throw new System.ArgumentException("'min' may not be greater than 'max'");
			}
			return min;
		}
		if (min.BitLength() > max.BitLength() / 2) {
			return CreateRandomInRange(Zero, max.Subtract(min), random).Add(min);
		}
		for (int i = 0; i < MAX_ITERATIONS; ++i) {
			BigInteger x = CreateRandomBigInteger(max.BitLength(), random);
			if (x.CompareTo(min) >= 0 && x.CompareTo(max) <= 0) {
				return x;
			}
		}
		// fall back to a faster (restricted) method
		return CreateRandomBigInteger(max.Subtract(min).BitLength() - 1, random).Add(min);
	}

	public static BigInteger FromUnsignedByteArray(byte[] buf) {
		return new BigInteger(1, buf);
	}

	public static BigInteger FromUnsignedByteArray(byte[] buf, int off, int length) {
		byte[] mag = buf;
		if (off != 0 || length != buf.Length) {
			mag = new byte[length];
			JavaSystem.Arraycopy(buf, off, mag, 0, length);
		}
		return new BigInteger(1, mag);
	}

	public static byte ByteValueExact(BigInteger x) {
		// don't use BigInteger.byteValueExact - not available on Android below API level 33
		if (x.BitLength() > 7) {
			throw new System.ArithmeticException("BigInteger out of byte range");
		}
		return Number.ByteValue(x);
	}

	public static short ShortValueExact(BigInteger x) {
		// don't use BigInteger.shortValueExact - not available on Android below API level 33
		if (x.BitLength() > 15) {
			throw new System.ArithmeticException("BigInteger out of short range");
		}
		return Number.ShortValue(x);
	}

	public static int IntValueExact(BigInteger x) {
		// don't use BigInteger.intValueExact - not available on Android below API level 33
		if (x.BitLength() > 31) {
			throw new System.ArithmeticException("BigInteger out of int range");
		}
		return x.IntValue();
	}

	public static long LongValueExact(BigInteger x) {
		// don't use BigInteger.longValueExact - not available on Android below API level 33
		if (x.BitLength() > 63) {
			throw new System.ArithmeticException("BigInteger out of long range");
		}
		return x.LongValue();
	}

	/// <summary>
	/// Compare two non-negative values for equality without an early exit. Both are laid out as
	/// unsigned big-endian byte arrays of the fixed public length <c>maxLen</c> before the
	/// comparison, so the comparison itself is length-uniform.
	/// </summary>
	/// <param name="maxLen">
	/// the public unsigned byte length both values are encoded to (e.g. from a group
	///               order or modulus).
	/// </param>
	/// <param name="a">the first value, non-null and non-negative.</param>
	/// <param name="b">the second value, non-null and non-negative.</param>
	/// <returns>true if <c>a</c> and <c>b</c> are numerically equal, false otherwise.</returns>
	/// <remarks>
	/// <para>
	/// Fixed-width encoding drops the two's-complement sign byte that <c>BigInteger.toByteArray()</c>
	/// prepends when the most-significant bit is set: without that, two values could serialise to
	/// different lengths (e.g. 256 vs 257 bytes for a 2048-bit value) purely according to that high
	/// bit, and the variable-time comparison would leak it. This is not perfectly constant-time -
	/// <c>java.math.BigInteger</c> has no constant-time serialisation, so the underlying
	/// <c>toByteArray()</c> still runs in time proportional to each value's magnitude - but the
	/// comparison no longer differs in length on the value's high bit. Intended for secret key
	/// material (RSA <c>d</c> and the CRT factors, DSA/DH/ElGamal/GOST <c>x</c>, EC <c>d</c>),
	/// which are all non-negative; the temporary unsigned encodings holding that secret material are
	/// zeroed before returning.
	/// </para><para>
	/// Both arguments must be non-null and non-negative; a negative value does not produce a meaningful
	/// result (and may throw <c>IllegalArgumentException</c>), and a null value throws
	/// <c>NullPointerException</c>.</para>
	/// </remarks>
	public static bool AreSecretValuesEqual(int maxLen, BigInteger a, BigInteger b) {
		byte[] aEnc = AsUnsignedByteArray(maxLen, a);
		byte[] bEnc = AsUnsignedByteArray(maxLen, b);
		bool equal = Arrays.ConstantTimeAreEqual(aEnc, bEnc);
		Arrays.Clear(aEnc);
		Arrays.Clear(bEnc);
		return equal;
	}

	public static bool HasAnySmallFactors(BigInteger x) {
		if (!x.TestBit(0)) {
			return true;
		}
		BigInteger y = SMALL_PRIMES_PRODUCT;
		if (x.BitLength() < SMALL_PRIMES_PRODUCT.BitLength()) {
			y = x;
			x = SMALL_PRIMES_PRODUCT;
		}
		return !ModOddIsCoprimeVar(x, y);
	}

	/// <summary>
	/// Return (X + Y) mod M for X and Y already in the range [0, M). The sum is formed at a fixed
	/// width and reduced by subtracting M unconditionally and then keeping or discarding the result
	/// with a mask, so neither the running time nor the memory access pattern depends on the values.
	/// </summary>
	/// <param name="M">the modulus, which must be positive.</param>
	/// <param name="X">a value in the range [0, M).</param>
	/// <param name="Y">a value in the range [0, M).</param>
	/// <returns>(X + Y) mod M.</returns>
	/// <remarks>
	/// Use this rather than <c>X.add(Y).mod(M)</c> when either operand is secret. A reduction
	/// short-circuits when the value it is given is already less than the modulus, so a sum that
	/// crosses the top of M is distinguishable from one that does not. Where the other operand is
	/// public that difference is a threshold predicate on the secret one, and a public operand the
	/// caller does not control turns repeated observations into a search over the secret.
	/// </remarks>
	public static BigInteger ModAdd(BigInteger M, BigInteger X, BigInteger Y) {
		if (M.Signum() != 1) {
			throw new System.ArithmeticException("BigInteger: modulus not positive");
		}
		if (X.Signum() < 0 || X.CompareTo(M) >= 0 || Y.Signum() < 0 || Y.CompareTo(M) >= 0) {
			throw new System.ArgumentException("'X' and 'Y' must be in the range [0, M)");
		}
		// the extra bit of width means X + Y, which is less than 2M, cannot carry out of the top
		// word, so one conditional subtraction of M is enough to reduce it
		int bits = M.BitLength() + 1;
		int[] m = ((int[])(object)Nat.FromBigInteger(bits, M));
		int len = m.Length;
		int[] x = ((int[])(object)Nat.FromBigInteger(bits, X));
		int[] y = ((int[])(object)Nat.FromBigInteger(bits, Y));
		int[] z = ((int[])(object)Nat.Create(len));
		int[] t = ((int[])(object)Nat.Create(len));
		Nat.Add(len, (uint[])(object)(x), (uint[])(object)(y), (uint[])(object)(z));
		int borrow = Nat.Sub(len, (uint[])(object)(z), (uint[])(object)(m), (uint[])(object)(t));
		// t = z - M, borrow non-zero exactly when z < M
		Nat.CMov(len, ~borrow, (uint[])(object)(t), 0, (uint[])(object)(z), 0);
		// keep t unless the subtraction went negative
		return Nat.ToBigInteger(len, (uint[])(object)(z));
	}

	/// <summary>
	/// Return (X - Y) mod M for X and Y already in the range [0, M). The difference is formed at a
	/// fixed width and brought back into range by adding M unconditionally and then keeping or
	/// discarding the result with a mask, so neither the running time nor the memory access pattern
	/// depends on the values.
	/// </summary>
	/// <param name="M">the modulus, which must be positive.</param>
	/// <param name="X">a value in the range [0, M).</param>
	/// <param name="Y">a value in the range [0, M).</param>
	/// <returns>(X - Y) mod M.</returns>
	/// <remarks>
	/// Use this rather than <c>X.subtract(Y).mod(M)</c> when either operand is secret. A negative
	/// value costs the reduction more work than a non-negative one, so whether the difference
	/// underflowed is distinguishable, and that is a comparison between the two operands - which,
	/// where one of them is public, is a threshold predicate on the secret one.
	/// </remarks>
	public static BigInteger ModSubtract(BigInteger M, BigInteger X, BigInteger Y) {
		if (M.Signum() != 1) {
			throw new System.ArithmeticException("BigInteger: modulus not positive");
		}
		if (X.Signum() < 0 || X.CompareTo(M) >= 0 || Y.Signum() < 0 || Y.CompareTo(M) >= 0) {
			throw new System.ArgumentException("'X' and 'Y' must be in the range [0, M)");
		}
		// X - Y lies in (-M, M), so a single conditional addition of M reduces it; the width is
		// the one modAdd uses, which leaves the borrow room to be seen rather than lost off the top
		int bits = M.BitLength() + 1;
		int[] m = ((int[])(object)Nat.FromBigInteger(bits, M));
		int len = m.Length;
		int[] x = ((int[])(object)Nat.FromBigInteger(bits, X));
		int[] y = ((int[])(object)Nat.FromBigInteger(bits, Y));
		int[] z = ((int[])(object)Nat.Create(len));
		int[] t = ((int[])(object)Nat.Create(len));
		int borrow = Nat.Sub(len, (uint[])(object)(x), (uint[])(object)(y), (uint[])(object)(z));
		// borrow non-zero exactly when X < Y
		Nat.Add(len, (uint[])(object)(z), (uint[])(object)(m), (uint[])(object)(t));
		// t = z + M, discarding the carry off the top
		Nat.CMov(len, borrow, (uint[])(object)(t), 0, (uint[])(object)(z), 0);
		// take t only where the difference went negative
		return Nat.ToBigInteger(len, (uint[])(object)(z));
	}

	/// <summary>
	/// Return (X * Y) mod M for an odd M and X, Y already in the range [0, M), by Montgomery
	/// multiplication over a fixed number of words. Every loop runs a value-independent number of
	/// times and no index depends on the operands.
	/// </summary>
	/// <param name="M">the modulus, which must be odd and positive.</param>
	/// <param name="X">a value in the range [0, M).</param>
	/// <param name="Y">a value in the range [0, M).</param>
	/// <returns>(X * Y) mod M.</returns>
	/// <remarks>
	/// <para>
	/// Use this rather than <c>X.multiply(Y).mod(M)</c> when either operand is secret. The product
	/// is up to twice the width of M, so the reduction is a real division rather than the single
	/// conditional subtraction <see cref="BigIntegers.ModAdd"/> needs, and how
	/// much work it does depends on the quotient - which is to say on the operands.
	/// </para><para>
	/// The quantities derived from M alone (R squared mod M, where R is 2 raised to the width of M
	/// rounded up to a word boundary, and the reduction multiplier) are computed with BigInteger,
	/// since M is the public modulus, and retained from one call to the next - callers run whole
	/// chains of order arithmetic against one group order. Whether a call reuses them depends only
	/// on the modulus.
	/// </para>
	/// </remarks>
	public static BigInteger ModMult(BigInteger M, BigInteger X, BigInteger Y) {
		if (!M.TestBit(0)) {
			throw new System.ArgumentException("'M' must be odd");
		}
		if (M.Signum() != 1) {
			throw new System.ArithmeticException("BigInteger: modulus not positive");
		}
		if (X.Signum() < 0 || X.CompareTo(M) >= 0 || Y.Signum() < 0 || Y.CompareTo(M) >= 0) {
			throw new System.ArgumentException("'X' and 'Y' must be in the range [0, M)");
		}
		int bits = M.BitLength();
		int[] m = ((int[])(object)Nat.FromBigInteger(bits, M));
		int len = m.Length;
		// R is 2^(32*len), which exceeds M, so R and the odd M are coprime and Montgomery form
		// exists. R^2 mod M and the reduction multiplier -M^-1 mod 2^32 depend only on the public
		// modulus, so the cache lookup keys on nothing secret; R^2 is the one BigInteger division
		// in the method, which is what makes it worth keeping.
		BigIntegers.MontgomeryConstants constants = montgomeryConstants;
		if (constants == null || !constants.m.Equals(M)) {
			constants = new BigIntegers.MontgomeryConstants(M, One.ShiftLeft(len << 6).Mod(M), -unchecked((int)(Mod.Inverse32(unchecked((uint)(m[0]))))));
			montgomeryConstants = constants;
		}
		BigInteger r2 = constants.r2;
		int mDash = constants.mDash;
		// the first product leaves X*Y*R^-1, the second multiplies by R^2*R^-1 to undo it
		int[] z = MontgomeryMultiply(len, ((int[])(object)Nat.FromBigInteger(bits, X)), ((int[])(object)Nat.FromBigInteger(bits, Y)), m, mDash);
		z = MontgomeryMultiply(len, z, ((int[])(object)Nat.FromBigInteger(bits, r2)), m, mDash);
		return Nat.ToBigInteger(len, (uint[])(object)(z));
	}

	/// <summary>
	/// The modulus-only quantities of <see cref="BigIntegers.ModMult"/>, held
	/// behind a volatile reference as a single-entry cache. The holder is immutable, so a reader
	/// sees either nothing or a complete entry, and a miss just recomputes.
	/// </summary>
	internal sealed partial class MontgomeryConstants {
		internal readonly BigInteger m;

		internal readonly BigInteger r2;

		internal readonly int mDash;

		internal MontgomeryConstants(BigInteger m, BigInteger r2, int mDash) {
			this.m = m;
			this.r2 = r2;
			this.mDash = mDash;
		}
	}

	private static volatile BigIntegers.MontgomeryConstants montgomeryConstants;

	/// <summary>
	/// Coarsely-integrated operand scanning: returns X * Y * R^-1 mod M in [0, M) for X, Y in
	/// [0, M). The accumulator carries two words of headroom above M so that every carry is
	/// absorbed by a fixed sequence of adds rather than by a ripple whose length would depend on
	/// the values.
	/// </summary>
	private static int[] MontgomeryMultiply(int len, int[] x, int[] y, int[] m, int mDash) {
		int[] t = new int[len + 2];
		for (int i = 0; i < len; ++i) {
			// t += x * y[i]
			long c = unchecked((int)(Nat.MulWordAddTo(len, unchecked((uint)(y[i])), (uint[])(object)(x), 0, (uint[])(object)(t), 0))) & 0xFFFFFFFFL;
			c += t[len] & 0xFFFFFFFFL;
			t[len] = (int)c;
			t[len + 1] = (int)(c >>> 32);
			// t += (t[0] * -M^-1) * M, which clears the bottom word, then t >>= 32
			c = unchecked((int)(Nat.MulWordAddTo(len, unchecked((uint)(t[0] * mDash)), (uint[])(object)(m), 0, (uint[])(object)(t), 0))) & 0xFFFFFFFFL;
			c += t[len] & 0xFFFFFFFFL;
			t[len] = (int)c;
			t[len + 1] += (int)(c >>> 32);
			JavaSystem.Arraycopy(t, 1, t, 0, len + 1);
			t[len + 1] = 0;
		}
		// t is below 2M and so occupies len+1 words: subtract M once if it is there to take
		int[] s = ((int[])(object)Nat.Create(len));
		int top = t[len];
		int borrow = Nat.Sub(len, (uint[])(object)(t), (uint[])(object)(m), (uint[])(object)(s));
		// take s = t - M when the top word is set, or when the subtraction did not go negative
		Nat.CMov(len, ((top | -top) >> 31) | ~borrow, (uint[])(object)(s), 0, (uint[])(object)(t), 0);
		// the word the subtraction consumed is still sitting above the result, so clear the
		// headroom: the returned array is wider than len and must not encode a different value
		// when read at its full width. Unconditional, so nothing here depends on the operands.
		t[len] = 0;
		t[len + 1] = 0;
		return t;
	}

	/// <summary>Return XE mod M for an odd M greater than 1.</summary>
	/// <param name="M">the modulus, odd and greater than 1.</param>
	/// <param name="X">the base, non-negative.</param>
	/// <param name="E">the exponent, non-negative.</param>
	/// <returns>XE mod M.</returns>
	/// <remarks>
	/// <para>
	/// The arithmetic is done in Montgomery form on word arrays whose length is fixed by the size of
	/// M, with a fixed 4-bit window over every bit of the exponent's word length. Each window's table
	/// entry is selected by reading all sixteen entries, and every product ends with a masked final
	/// subtraction, so the sequence of operations and memory accesses depends only on the sizes of
	/// M and E, not on their values or on the value of X. The bit length of E, and so its word
	/// length, is still visible.
	/// </para>
	/// <para>
	/// X may be any non-negative value. One with fewer bits than M.bitLength() plus the word length
	/// used for M (for example an RSA ciphertext reduced by one of the primes) is reduced within the
	/// same arithmetic; a larger X is first reduced with <c>BigInteger.mod(BigInteger)</c>.
	/// </para>
	/// </remarks>
	public static BigInteger ModOddPow(BigInteger M, BigInteger X, BigInteger E) {
		if (!M.TestBit(0) || M.CompareTo(One) <= 0) {
			throw new System.ArgumentException("'M' must be odd and greater than 1");
		}
		if (X.Signum() < 0) {
			throw new System.ArgumentException("'X' cannot be negative");
		}
		if (E.Signum() < 0) {
			throw new System.ArgumentException("'E' cannot be negative");
		}
		int mBits = M.BitLength();
		// one word more than M needs, so that 2M < R = 2^(32 * len)
		int len = (mBits >>> 5) + 1;
		if (X.BitLength() >= mBits + (len << 5)) {
			X = X.Mod(M);
		}
		int[] m = ((int[])(object)Nat.FromBigInteger(len << 5, M));
		int[] xx = ((int[])(object)Nat.FromBigInteger(len << 6, X));
		int[] e = ((int[])(object)Nat.FromBigInteger(JavaMath.Max(E.BitLength(), 1), E));
		int[] z = ((int[])(object)Nat.Create(len));
		ImplModOddPow(len, m, xx, e, z);
		return Nat.ToBigInteger(len, (uint[])(object)(z));
	}

	private static void ImplModOddPow(int len, int[] m, int[] xx, int[] e, int[] z) {
		int mDash = -unchecked((int)(Mod.Inverse32(unchecked((uint)(m[0])))));
		int[] t = ((int[])(object)Nat.Create(len + 1));
		int[] tt = ((int[])(object)Nat.Create((len << 1) + 1));
		// r2 = R^2 mod M: double from 1 up to 2^(33 * len), with a masked subtraction at each step,
		// then five squarings, each taking 2^b to 2^(2b - 32 * len), reach 2^(64 * len)
		int[] r2 = ((int[])(object)Nat.Create(len));
		int[] s = ((int[])(object)Nat.Create(len));
		r2[0] = 1;
		for (int i = 0; i < 33 * len; ++i) {
			Nat.ShiftUpBit(len, (uint[])(object)(r2), unchecked((uint)(0)));
			int borrow = Nat.Sub(len, (uint[])(object)(r2), (uint[])(object)(m), (uint[])(object)(s));
			Nat.CMov(len, ~borrow, (uint[])(object)(s), 0, (uint[])(object)(r2), 0);
		}
		for (int i = 0; i < 5; ++i) {
			MontSquare(len, r2, m, mDash, tt, r2);
		}
		int[] unit = ((int[])(object)Nat.Create(len));
		unit[0] = 1;
		// X R^-1 by reduction of the double-length X, then two products with R^2 give X R
		int[] xm = ((int[])(object)Nat.Create(len));
		JavaSystem.Arraycopy(xx, 0, tt, 0, len << 1);
		tt[len << 1] = 0;
		MontReduce(len, tt, m, mDash, xm);
		MontMul(len, xm, r2, m, mDash, t, xm);
		MontMul(len, xm, r2, m, mDash, t, xm);
		int[][] table = new int[16][];
		table[0] = ((int[])(object)Nat.Create(len));
		MontMul(len, r2, unit, m, mDash, t, table[0]);
		table[1] = xm;
		for (int i = 2; i < 16; ++i) {
			table[i] = ((int[])(object)Nat.Create(len));
			MontMul(len, table[i - 1], xm, m, mDash, t, table[i]);
		}
		int[] acc = ((int[])(object)Nat.Copy(len, (uint[])(object)(table[0])));
		int[] sel = ((int[])(object)Nat.Create(len));
		for (int w = (e.Length << 3) - 1; w >= 0; --w) {
			MontSquare(len, acc, m, mDash, tt, acc);
			MontSquare(len, acc, m, mDash, tt, acc);
			MontSquare(len, acc, m, mDash, tt, acc);
			MontSquare(len, acc, m, mDash, tt, acc);
			int bits = (e[w >>> 3] >>> ((w & 7) << 2)) & 15;
			for (int j = 0; j < len; ++j) {
				sel[j] = 0;
			}
			for (int k = 0; k < 16; ++k) {
				int mask = ((k ^ bits) - 1) >> 31;
				int[] entry = table[k];
				for (int j = 0; j < len; ++j) {
					sel[j] |= entry[j] & mask;
				}
			}
			MontMul(len, acc, sel, m, mDash, t, acc);
		}
		MontMul(len, acc, unit, m, mDash, t, z);
	}

	/// <summary>
	/// z = x * y * R^-1 mod M in [0, M) for x, y in [0, M), with 2M &lt; R. The words of t are the
	/// workspace; z may be x or y.
	/// </summary>
	private static void MontMul(int len, int[] x, int[] y, int[] m, int mDash, int[] t, int[] z) {
		for (int j = 0; j <= len; ++j) {
			t[j] = 0;
		}
		long y0 = y[0] & 0xFFFFFFFFL;
		long m0 = m[0] & 0xFFFFFFFFL;
		for (int i = 0; i < len; ++i) {
			long xi = x[i] & 0xFFFFFFFFL;
			long c1 = (t[0] & 0xFFFFFFFFL) + xi * y0;
			long u = ((int)c1 * mDash) & 0xFFFFFFFFL;
			// the low word of c2 is zero by the choice of u
			long c2 = (c1 & 0xFFFFFFFFL) + u * m0;
			c1 >>>= 32;
			c2 >>>= 32;
			for (int j = 1; j < len; ++j) {
				c1 += (t[j] & 0xFFFFFFFFL) + xi * (y[j] & 0xFFFFFFFFL);
				c2 += (c1 & 0xFFFFFFFFL) + u * (m[j] & 0xFFFFFFFFL);
				c1 >>>= 32;
				t[j - 1] = (int)c2;
				c2 >>>= 32;
			}
			c1 += t[len] & 0xFFFFFFFFL;
			c2 += c1 & 0xFFFFFFFFL;
			t[len - 1] = (int)c2;
			t[len] = (int)((c2 >>> 32) + (c1 >>> 32));
		}
		MontFinalSub(len, t, 0, m, z);
	}

	/// <summary>
	/// z = x * x * R^-1 mod M in [0, M) for x in [0, M), using tt (2 * len + 1 words) as workspace;
	/// z may be x.
	/// </summary>
	private static void MontSquare(int len, int[] x, int[] m, int mDash, int[] tt, int[] z) {
		Nat.Square(len, (uint[])(object)(x), (uint[])(object)(tt));
		tt[len << 1] = 0;
		MontReduce(len, tt, m, mDash, z);
	}

	/// <summary>
	/// z = tt * R^-1 mod M in [0, M) for tt (2 * len + 1 words, top word zero) below M * R. The
	/// contents of tt are overwritten.
	/// </summary>
	private static void MontReduce(int len, int[] tt, int[] m, int mDash, int[] z) {
		long hi = 0;
		for (int i = 0; i < len; ++i) {
			long u = (tt[i] * mDash) & 0xFFFFFFFFL;
			long c = 0;
			for (int j = 0; j < len; ++j) {
				c += (tt[i + j] & 0xFFFFFFFFL) + u * (m[j] & 0xFFFFFFFFL);
				tt[i + j] = (int)c;
				c >>>= 32;
			}
			// the carry out of word i + len waits for the next row, so every row is the same length
			c += (tt[i + len] & 0xFFFFFFFFL) + hi;
			tt[i + len] = (int)c;
			hi = c >>> 32;
		}
		tt[len << 1] = (int)hi;
		MontFinalSub(len, tt, len, m, z);
	}

	/// <summary>z = t - M if t &gt;= M, else t, for the (len + 1)-word t at tOff below 2M.</summary>
	private static void MontFinalSub(int len, int[] t, int tOff, int[] m, int[] z) {
		int top = t[tOff + len];
		int borrow = Nat.Sub(len, (uint[])(object)(t), tOff, (uint[])(object)(m), 0, (uint[])(object)(z), 0);
		// keep t only when the subtraction went negative and no word sits above it
		int keep = borrow & ~((top | -top) >> 31);
		Nat.CMov(len, keep, (uint[])(object)(t), tOff, (uint[])(object)(z), 0);
	}

	public static BigInteger ModOddInverse(BigInteger M, BigInteger X) {
		BigInteger z = ImplModOddInverse(M, X);
		if (z == null) {
			throw new System.ArithmeticException("BigInteger not invertible.");
		}
		return z;
	}

	// null when X is not invertible
	private static BigInteger ImplModOddInverse(BigInteger M, BigInteger X) {
		if (!M.TestBit(0)) {
			throw new System.ArgumentException("'M' must be odd");
		}
		if (M.Signum() != 1) {
			throw new System.ArithmeticException("BigInteger: modulus not positive");
		}
		if (X.Signum() < 0 || X.BitLength() > M.BitLength()) {
			X = X.Mod(M);
		}
		int bits = M.BitLength();
		int[] m = ((int[])(object)Nat.FromBigInteger(bits, M));
		int[] x = ((int[])(object)Nat.FromBigInteger(bits, X));
		int len = m.Length;
		int[] z = ((int[])(object)Nat.Create(len));
		if (0 == Mod.ModOddInverse(m, x, z)) {
			return null;
		}
		return Nat.ToBigInteger(len, (uint[])(object)(z));
	}

	public static BigInteger ModOddInverseVar(BigInteger M, BigInteger X) {
		if (!M.TestBit(0)) {
			throw new System.ArgumentException("'M' must be odd");
		}
		if (M.Signum() != 1) {
			throw new System.ArithmeticException("BigInteger: modulus not positive");
		}
		if (M.Equals(One)) {
			return Zero;
		}
		if (X.Signum() < 0 || X.BitLength() > M.BitLength()) {
			X = X.Mod(M);
		}
		if (X.Equals(One)) {
			return One;
		}
		int bits = M.BitLength();
		int[] m = ((int[])(object)Nat.FromBigInteger(bits, M));
		int[] x = ((int[])(object)Nat.FromBigInteger(bits, X));
		int len = m.Length;
		int[] z = ((int[])(object)Nat.Create(len));
		if (!Mod.ModOddInverseVar(m, x, z)) {
			throw new System.ArithmeticException("BigInteger not invertible.");
		}
		return Nat.ToBigInteger(len, (uint[])(object)(z));
	}

	public static bool ModOddIsCoprime(BigInteger M, BigInteger X) {
		if (!M.TestBit(0)) {
			throw new System.ArgumentException("'M' must be odd");
		}
		if (M.Signum() != 1) {
			throw new System.ArithmeticException("BigInteger: modulus not positive");
		}
		if (X.Signum() < 0 || X.BitLength() > M.BitLength()) {
			X = X.Mod(M);
		}
		int bits = M.BitLength();
		int[] m = ((int[])(object)Nat.FromBigInteger(bits, M));
		int[] x = ((int[])(object)Nat.FromBigInteger(bits, X));
		return 0 != Mod.ModOddIsCoprime(m, x);
	}

	public static bool ModOddIsCoprimeVar(BigInteger M, BigInteger X) {
		if (!M.TestBit(0)) {
			throw new System.ArgumentException("'M' must be odd");
		}
		if (M.Signum() != 1) {
			throw new System.ArithmeticException("BigInteger: modulus not positive");
		}
		if (X.Signum() < 0 || X.BitLength() > M.BitLength()) {
			X = X.Mod(M);
		}
		if (X.Equals(One)) {
			return true;
		}
		int bits = M.BitLength();
		int[] m = ((int[])(object)Nat.FromBigInteger(bits, M));
		int[] x = ((int[])(object)Nat.FromBigInteger(bits, X));
		return Mod.ModOddIsCoprimeVar(m, x);
	}

	public static int GetUnsignedByteLength(BigInteger n) {
		if (n.Equals(Zero)) {
			return 1;
		}
		return (n.BitLength() + 7) / 8;
	}

	/// <summary>Return a positive BigInteger in the range of 0 to 2**bitLength - 1.</summary>
	/// <param name="bitLength">maximum bit length for the generated BigInteger.</param>
	/// <param name="random">a source of randomness.</param>
	/// <returns>a positive BigInteger</returns>
	public static BigInteger CreateRandomBigInteger(int bitLength, SecureRandom random) {
		return new BigInteger(1, CreateRandom(bitLength, random));
	}

	/// <summary>Return a private exponent randomised for use in a variable-time modular exponentiation.</summary>
	/// <param name="exponent">the private exponent to randomise.</param>
	/// <param name="groupOrder">an order the base is raised to giving 1 - see above.</param>
	/// <param name="random">a source of randomness.</param>
	/// <returns>exponent plus a random multiple of groupOrder.</returns>
	/// <remarks>
	/// <para>
	/// <c>BigInteger.modPow(BigInteger, BigInteger)</c> carries no constant-time guarantee and its
	/// running time varies with the exponent, so where an exponent carries long-term secret material
	/// and the base is chosen by a peer, the exponent should be randomised before each use. This
	/// returns <c>exponent + c * groupOrder</c> for a small random <c>c</c>, which does
	/// not change the result of the exponentiation because
	/// <c>basegroupOrder = 1</c>.
	/// </para><para>
	/// The caller owns that premise, and it is the easy thing to get wrong. The order must be
	/// one the base actually has:
	/// </para><list type="bullet">
	/// <item><description>Pass the subgroup order q only when the base is known to lie in that subgroup - a
	/// domain generator <c>g</c> chosen with <c>gq = 1</c>, or a peer value that
	/// has been verified with <c>vq = 1</c>.</description></item>
	/// <item><description>Pass p-1 for a caller- or peer-supplied base that has only been range-checked. Any
	/// value coprime to a prime p satisfies <c>basep-1 = 1</c> by Fermat, so this
	/// always holds.</description></item>
	/// <item><description>Pass phi(n) for a composite modulus, which only the private-key holder can do.</description></item>
	/// </list>
	/// Passing q for a base outside the order-q subgroup silently returns the wrong answer for an odd
	/// multiple - for a safe prime that is roughly half of the range-valid bases - and no known-answer
	/// test will catch it, since the randomisation is otherwise result-preserving.
	/// <para>
	/// What this does and does not buy. The multiple is small - between 128 and 255 times
	/// groupOrder, drawn from seven random bits - so it lengthens the exponent by exactly eight bits
	/// rather than doubling the work, and every call raises a different exponent of the same length.
	/// That is aimed squarely at what <c>BigInteger.modPow(BigInteger, BigInteger)</c> leaks about
	/// the exponent it is handed: the bit length and the bit pattern, which drive the number of
	/// squarings and multiplications. After blinding, no single operation is performed on the private
	/// exponent itself, so an adversary reading one trace - or a handful - no longer reads its bits.
	/// </para><para>
	/// It is not, however, a constant-time exponentiation, and it is not a substitute for one. Two
	/// limits are worth being explicit about:
	/// </para><list type="bullet">
	/// <item><description>Seven bits give only 128 distinct blinded exponents for a given exponent and order. An
	/// adversary who can measure many operations under the same long-term exponent can
	/// average over that space, which is small enough to enumerate. This raises the cost of a
	/// repeated-measurement attack; it does not remove it. Where an exponent is long lived and the
	/// operation can be triggered and timed at will - static-static agreement, or signing on
	/// demand - treat that as the residual risk, and prefer a primitive with a real constant-time
	/// guarantee if one exists for the algorithm. Where the base is the peer's to choose,
	/// <see cref="BigIntegers.ModOddPow"/> is the exponentiation to use
	/// instead.</description></item>
	/// <item><description>Only the exponent is randomised. The base and the modulus reach modPow unchanged, so any
	/// leakage that depends on them - the windowing table modPow builds from the base, for one - is
	/// unaffected. That is the right trade for the protocols this is used in, where the base is a
	/// public or peer-supplied value and the exponent is the secret, but it is not a general
	/// side-channel defence for the exponentiation.</description></item>
	/// </list>
	/// </remarks>
	public static BigInteger CreateBlindedExponent(BigInteger exponent, BigInteger groupOrder, SecureRandom random) {
		int randomBits = 7;
		BigInteger blind = CreateRandomBigInteger(randomBits, random).SetBit(randomBits);
		return exponent.Add(blind.Multiply(groupOrder));
	}

	/// <summary>Return a prime number candidate of the specified bit length.</summary>
	/// <param name="bitLength">bit length for the generated BigInteger.</param>
	/// <param name="random">a source of randomness.</param>
	/// <returns>a positive BigInteger of numBits length</returns>
	public static BigInteger CreateRandomPrime(int bitLength, int certainty, SecureRandom random) {
		// BigInteger implementations use the SecureRandom in varying ways, making testing difficult
		//        return new BigInteger(bitLength, certainty, random);
		if (bitLength < 2) {
			throw new System.ArgumentException("bitLength < 2");
		}
		if (bitLength == 2) {
			return (random.NextInt() < 0) ? Two : Three;
		}
		int nBytes = (bitLength + 7) / 8;
		int xBits = 8 * nBytes - bitLength;
		byte[] @base = new byte[nBytes];
		for (; ; ) {
			random.NextBytes(@base);
			// strip off excess bits, set MSB and LSB
			@base[0] = (byte)(((sbyte)@base[0] & (0xFF >>> xBits)) | 1 << (7 - xBits));
			@base[@base.Length - 1] = unchecked((byte)(@base[@base.Length - 1] | (0x01)));
			BigInteger rv = new BigInteger(1, @base);
			int count = 0;
			do {
				if (!HasAnySmallFactors(rv)) {
					if (rv.IsProbablePrime(certainty)) {
						return rv;
					}
					break;
				}
				rv = rv.Add(Two);
			} while (++count < 256 && rv.BitLength() == bitLength);
		}
	}

	public static void WriteUnsignedByteArray(System.IO.Stream @out, BigInteger n) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		byte[] b = n.ToByteArray();
		int off = b[0] == 0 ? 1 : 0;
		int len = b.Length - off;
		out_.Write(b, off, len);
	}

	private static byte[] CreateRandom(int bitLength, SecureRandom random) {
		if (bitLength < 1) {
			throw new System.ArgumentException("bitLength must be at least 1");
		}
		int nBytes = (bitLength + 7) / 8;
		byte[] rv = new byte[nBytes];
		random.NextBytes(rv);
		// strip off any excess bits in the MSB
		int xBits = 8 * nBytes - bitLength;
		rv[0] &= (byte)(255 >>> xBits);
		return rv;
	}

	public partial class Cache {
		internal readonly Map<BigInteger, bool?> values = new WeakHashMap<BigInteger, bool?>();

		internal readonly BigInteger[] preserve = new BigInteger[8];

		internal int preserveCounter = 0;

		public virtual void Add(BigInteger value) {
			lock (this) {
				values.Put(value, Boolean.TRUE);
				preserve[preserveCounter] = value;
				preserveCounter = (preserveCounter + 1) % preserve.Length;
			}
		}

		public virtual bool Contains(BigInteger value) {
			lock (this) {
				return values.ContainsKey(value);
			}
		}

		public virtual int Size() {
			lock (this) {
				return values.Size();
			}
		}

		public virtual void Clear() {
			lock (this) {
				values.Clear();
				for (int i = 0; i != preserve.Length; i++) {
					preserve[i] = null;
				}
			}
		}
	}
}
