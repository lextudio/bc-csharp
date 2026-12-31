namespace Org.BouncyCastle.Math.Raw;

using Org.BouncyCastle.Sharpen;

public partial class Gf16 {
	// SWAR per-nibble masks for the bitsliced GF(16) multiply-by-x step.
	private const long NIBBLE_LSBS = 0x7777777777777777L;

	private const long NIBBLE_MSBS = unchecked((long)0x8888888888888888UL);

	/// <summary>
	/// One step of the bitsliced, word-parallel GF(16) scalar-times-vector
	/// multiply-accumulate. Returns the contribution to XOR into the accumulator
	/// for a single 16-nibble packed input limb <c>v</c>, given the four
	/// broadcast scalar-bit masks <c>m0..m3</c> (each 0 or -1, one per bit of
	/// the GF(16) scalar). The caller hoists the mask computation outside its
	/// limb loop.
	/// </summary>
	/// <param name="v">16 GF(16) nibbles packed into a long.</param>
	/// <param name="m0">broadcast mask (0 or -1) for scalar bit 0.</param>
	/// <param name="m1">broadcast mask (0 or -1) for scalar bit 1.</param>
	/// <param name="m2">broadcast mask (0 or -1) for scalar bit 2.</param>
	/// <param name="m3">broadcast mask (0 or -1) for scalar bit 3.</param>
	/// <returns>the multiply-accumulate contribution for this limb.</returns>
	/// <remarks>
	/// This is the constant-time, table-free GF(16) kernel shared by UOV's
	/// <c>GF.vecMadd16</c> and MAYO's <c>GF16Utils.mVecMulAdd</c>: a mask-select
	/// on the scalar bits plus a SWAR multiply-by-x that folds x+1 (0x3) per
	/// nibble for the field polynomial x^4 + x + 1. No data-dependent branch and
	/// no secret-indexed table.
	/// </remarks>
	public static long MulAddStep16(long v, long m0, long m1, long m2, long m3) {
		long r = v & m0;
		long msb3 = (v & NIBBLE_MSBS) >>> 3;
		v = ((v & NIBBLE_LSBS) << 1) ^ (msb3 + (msb3 << 1));
		r ^= v & m1;
		msb3 = (v & NIBBLE_MSBS) >>> 3;
		v = ((v & NIBBLE_LSBS) << 1) ^ (msb3 + (msb3 << 1));
		r ^= v & m2;
		msb3 = (v & NIBBLE_MSBS) >>> 3;
		v = ((v & NIBBLE_LSBS) << 1) ^ (msb3 + (msb3 << 1));
		r ^= v & m3;
		return r;
	}

	/// <summary>GF(16) multiplication mod x^4 + x + 1.</summary>
	/// <param name="a">an element in GF(16) (only the lower 4 bits are used)</param>
	/// <param name="b">an element in GF(16) (only the lower 4 bits are used)</param>
	/// <returns>the product a * b in GF(16)</returns>
	/// <remarks>
	/// Table-free, branch-free carryless multiply followed by reduction modulo x^4 + x + 1, so the
	/// multiply carries no secret-indexed memory access (no L3 cache-timing side channel) — the
	/// form used by the SNOVA and MAYO reference implementations' production (Opt / AVX2) builds.
	/// Please ensure a &lt;= 0x0F and b &lt;= 0x0F.
	/// </remarks>
	public static byte Mul(byte a, byte b) {
		return (byte)Mul((int)(sbyte)a, (int)(sbyte)b);
	}

	/// <summary>
	/// GF(16) multiplication mod x^4 + x + 1; table-free, branch-free (see <see cref="Gf16.Mul"/>).
	/// Please ensure a &lt;= 0x0F and b &lt;= 0x0F.
	/// </summary>
	/// <param name="a">an element in GF(16) (only the lower 4 bits are used)</param>
	/// <param name="b">an element in GF(16) (only the lower 4 bits are used)</param>
	/// <returns>the product a * b in GF(16)</returns>
	public static int Mul(int a, int b) {
		// carryless multiply: XOR the b-shifts selected by the bits of a
		int p = (a & 1) * b;
		p ^= (a & 2) * b;
		p ^= (a & 4) * b;
		p ^= (a & 8) * b;
		// reduce mod x^4 + x + 1: fold the high nibble back (x^4 = x + 1)
		int topP = p & 0xF0;
		return (p ^ (topP >> 4) ^ (topP >> 3)) & 0x0F;
	}

	/// <summary>
	/// Byte-lane parallel GF(16) multiply: multiplies the single GF(16) scalar <c>a</c> into up to
	/// eight GF(16) elements packed one-per-byte in <c>b</c> (each in the low nibble of its byte), all
	/// at once and table-free. The batched, constant-time form of <see cref="Gf16.Mul"/> used to
	/// multiply a scalar by a whole packed matrix row (the SNOVA / MAYO <c>mul_fx8</c>).
	/// </summary>
	/// <param name="a">a GF(16) scalar (only the lower 4 bits are used)</param>
	/// <param name="b">up to eight GF(16) elements, one per byte lane</param>
	/// <returns>the eight products, one per byte lane</returns>
	public static long MulFx8(int a, long b) {
		long p = (a & 1) * b;
		p ^= (a & 2) * b;
		p ^= (a & 4) * b;
		p ^= (a & 8) * b;
		long topP = p & unchecked((long)0xF0F0F0F0F0F0F0F0UL);
		return (p ^ (topP >>> 4) ^ (topP >>> 3)) & 0x0F0F0F0F0F0F0F0FL;
	}

	/// <summary>
	/// Constant-time GF(16) squaring over x^4 + x + 1. Squaring is GF(2)-linear,
	/// so <c>a^2</c> is just the bit-spread of <c>a</c> (interleave a zero
	/// between each bit, via <see cref="Interleave.Expand4to8"/>) reduced mod 0x13.
	/// <c>x^4 = x + 1</c> means the folded-down high nibble multiplies by 0x3,
	/// computed branchlessly as <c>d ^ (d&lt;&lt;1)</c> = <c>d * (1 + x)</c>; one fold
	/// suffices here (unlike GF(256)) because 0x3 is degree 1. Returns the same
	/// value as <see cref="Gf16.Mul">mul(a, a)</see> but with no per-term work —
	/// table-free, branchless, and faster (~1.35x on HotSpot C2), so it replaces
	/// the squarings in <see cref="Gf16.Inv"/>.
	/// </summary>
	public static int Sqr(int a) {
		int c = Interleave.Expand4to8(a);
		// a^2 unreduced: bits 0,2,4,6
		int d = c >>> 4;
		// high bits -> 0,2
		c &= 0xf;
		return c ^ d ^ (d << 1);
		// + d*(1+x) = d*0x3
	}

	/// <summary>
	/// Multiplicative inverse in GF(16), table-free: a^14 = a^-1 (since a^15 = 1 for a != 0; 0 maps to
	/// 0), so the inverse carries no secret-indexed memory access. Matches the SNOVA / MAYO reference
	/// <c>gf16_inv</c> / <c>inverse_f</c>.
	/// </summary>
	public static byte Inv(byte a) {
		return (byte)Inv((int)(sbyte)a);
	}

	/// <summary>
	/// Multiplicative inverse in GF(16); table-free, branch-free (see <see cref="Gf16.Inv"/>).
	/// The three squarings go through <see cref="Gf16.Sqr"/>; the two genuine products
	/// through <see cref="Gf16.Mul"/>.
	/// </summary>
	/// <param name="a">an element in GF(16) (only the lower 4 bits are used)</param>
	/// <returns>the inverse a^-1 in GF(16), or 0 when <c>a == 0</c></returns>
	public static int Inv(int a) {
		int x = a & 0x0F;
		int a2 = Sqr(x);
		int a4 = Sqr(a2);
		int a8 = Sqr(a4);
		int a6 = Mul(a2, a4);
		return Mul(a8, a6);
	}

	/// <summary>
	/// Decodes an encoded byte array.
	/// Each byte in the input contains two nibbles (4-bit values); the lower nibble is stored first,
	/// followed by the upper nibble.
	/// </summary>
	/// <param name="input">the input byte array (each byte holds two 4-bit values)</param>
	/// <param name="output">the output array that will hold the decoded nibbles (one per byte)</param>
	/// <param name="outputLen">the total number of nibbles to decode</param>
	public static void Decode(byte[] input, byte[] output, int outputLen) {
		int i;
		int decIndex = 0;
		int blocks = outputLen >> 1;
		// Process pairs of nibbles from each byte
		for (i = 0; i < blocks; i++) {
			// Extract the lower nibble
			output[decIndex++] = (byte)(input[i] & 0x0F);
			// Extract the upper nibble (shift right 4 bits)
			output[decIndex++] = (byte)(((sbyte)input[i] >>> 4) & 0x0F);
		}
		// If there is an extra nibble (odd number of nibbles), decode only the lower nibble
		if ((outputLen & 1) == 1) {
			output[decIndex] = (byte)(input[i] & 0x0F);
		}
	}

	public static void Decode(byte[] input, int inOff, byte[] output, int outOff, int outputLen) {
		// Process pairs of nibbles from each byte
		int blocks = outputLen >> 1;
		for (int i = 0; i < blocks; i++) {
			// Extract the lower nibble
			output[outOff++] = (byte)(input[inOff] & 0x0F);
			// Extract the upper nibble (shift right 4 bits)
			output[outOff++] = (byte)(((sbyte)input[inOff++] >>> 4) & 0x0F);
		}
		// If there is an extra nibble (odd number of nibbles), decode only the lower nibble
		if ((outputLen & 1) == 1) {
			output[outOff] = (byte)(input[inOff] & 0x0F);
		}
	}

	/// <summary>
	/// Encodes an array of 4-bit values into a byte array.
	/// Two 4-bit values are packed into one byte, with the first nibble stored in the lower 4 bits
	/// and the second nibble stored in the upper 4 bits.
	/// </summary>
	/// <param name="input">the input array of 4-bit values (stored as bytes, only lower 4 bits used)</param>
	/// <param name="output">the output byte array that will hold the encoded bytes</param>
	/// <param name="inputLen">the number of nibbles in the input array</param>
	public static void Encode(byte[] input, byte[] output, int inputLen) {
		int i;
		int inOff = 0;
		int blocks = inputLen >> 1;
		// Process pairs of 4-bit values
		for (i = 0; i < blocks; i++) {
			int lowerNibble = input[inOff++] & 0x0F;
			int upperNibble = (input[inOff++] & 0x0F) << 4;
			output[i] = (byte)(lowerNibble | upperNibble);
		}
		// If there is an extra nibble (odd number of nibbles), store it directly in lower 4 bits.
		if ((inputLen & 1) == 1) {
			output[i] = (byte)(input[inOff] & 0x0F);
		}
	}

	public static void Encode(byte[] input, byte[] output, int outOff, int inputLen) {
		int i;
		int inOff = 0;
		int blocks = inputLen >> 1;
		// Process pairs of 4-bit values
		for (i = 0; i < blocks; i++) {
			int lowerNibble = input[inOff++] & 0x0F;
			int upperNibble = (input[inOff++] & 0x0F) << 4;
			output[outOff++] = (byte)(lowerNibble | upperNibble);
		}
		// If there is an extra nibble (odd number of nibbles), store it directly in lower 4 bits.
		if ((inputLen & 1) == 1) {
			output[outOff] = (byte)(input[inOff] & 0x0F);
		}
	}

	public static byte InnerProduct(byte[] a, int aOff, byte[] b, int bOff, int rank) {
		byte result = 0;
		for (int k = 0; k < rank; ++k, bOff += rank) {
			result ^= Mul(a[aOff++], b[bOff]);
		}
		return result;
	}
}
