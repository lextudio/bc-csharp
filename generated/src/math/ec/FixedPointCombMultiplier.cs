namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using IECLookupTable = Org.BouncyCastle.Math.EC.IECLookupTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Nat = Org.BouncyCastle.Math.Raw.Nat;

public partial class FixedPointCombMultiplier : AbstractECMultiplier {
	protected override ECPoint MultiplyPositive(ECPoint p, BigInteger k) {
		ECCurve c = p.Curve;
		int size = FixedPointUtilities.GetCombSize(c);
		if (k.BitLength() > size) {
			/*
			 * TODO The comb works best when the scalars are less than the (possibly unknown) order.
			 * Still, if we want to handle larger scalars, we could allow customization of the comb
			 * size, or alternatively we could deal with the 'extra' bits either by running the comb
			 * multiple times as necessary, or by using an alternative multiplier as prelude.
			 */
			throw new System.InvalidOperationException("fixed-point comb doesn't support scalars larger than the curve order");
		}
		FixedPointPreCompInfo info = FixedPointUtilities.Precompute(p);
		IECLookupTable lookupTable = info.LookupTable;
		int width = info.Width;
		int d = (size + width - 1) / width;
		ECPoint R = c.Infinity;
		int fullComb = d * width;
		int[] K = ((int[])(object)Nat.FromBigInteger(fullComb, k));
		int top = fullComb - 1;
		for (int i = 0; i < d; ++i) {
			int secretIndex = 0;
			for (int j = top - i; j >= 0; j -= d) {
				int secretBit = K[j >>> 5] >>> (j & 0x1F);
				secretIndex ^= secretBit >>> 1;
				secretIndex <<= 1;
				secretIndex ^= secretBit;
			}
			ECPoint add = lookupTable.Lookup(secretIndex);
			R = R.TwicePlus(add);
		}
		return R.Add(info.Offset);
	}
}
