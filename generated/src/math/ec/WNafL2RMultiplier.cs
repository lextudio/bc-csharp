namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Integers = Org.BouncyCastle.Utilities.Integers;

/// <summary>
/// Class implementing the WNAF (Window Non-Adjacent Form) multiplication
/// algorithm.
/// </summary>
public partial class WNafL2RMultiplier : AbstractECMultiplier {
	/// <summary>
	/// Multiplies <c>this</c> by an integer <c>k</c> using the
	/// Window NAF method.
	/// </summary>
	/// <param name="k">The integer by which <c>this</c> is multiplied.</param>
	/// <returns>
	/// A new <c>ECPoint</c> which equals <c>this</c>
	/// multiplied by <c>k</c>.
	/// </returns>
	protected override ECPoint MultiplyPositive(ECPoint p, BigInteger k) {
		int minWidth = WNafUtilities.GetWindowSize(k.BitLength());
		WNafPreCompInfo info = WNafUtilities.Precompute(p, minWidth, true);
		ECPoint[] preComp = info.PreComp;
		ECPoint[] preCompNeg = info.PreCompNeg;
		int width = info.Width;
		int[] wnaf = WNafUtilities.GenerateCompactWindowNaf(width, k);
		ECPoint R = p.Curve.Infinity;
		int i = wnaf.Length;
		/*
		 * NOTE: We try to optimize the first window using the precomputed points to substitute an
		 * addition for 2 or more doublings.
		 */
		if (i > 1) {
			int wi = wnaf[--i];
			int digit = wi >> 16;
			int zeroes = wi & 0xFFFF;
			int n = JavaMath.Abs(digit);
			ECPoint[] table = digit < 0 ? preCompNeg : preComp;
			// Optimization can only be used for values in the lower half of the table
			if ((n << 2) < (1 << width)) {
				int highest = Integers.BitLength(n);
				// TODO Get addition/doubling cost ratio from curve and compare to 'scale' to see if worth substituting?
				int scale = width - highest;
				int lowBits = n ^ (1 << (highest - 1));
				int i1 = ((1 << (width - 1)) - 1);
				int i2 = (lowBits << scale) + 1;
				R = table[i1 >>> 1].Add(table[i2 >>> 1]);
				zeroes -= scale;
				//              System.out.println("Optimized: 2^" + scale + " * " + n + " = " + i1 + " + " + i2);
			}
			else {
				R = table[n >>> 1];
			}
			R = R.TimesPow2(zeroes);
		}
		while (i > 0) {
			int wi = wnaf[--i];
			int digit = wi >> 16;
			int zeroes = wi & 0xFFFF;
			int n = JavaMath.Abs(digit);
			ECPoint[] table = digit < 0 ? preCompNeg : preComp;
			ECPoint r = table[n >>> 1];
			R = R.TwicePlus(r);
			R = R.TimesPow2(zeroes);
		}
		return R;
	}
}
