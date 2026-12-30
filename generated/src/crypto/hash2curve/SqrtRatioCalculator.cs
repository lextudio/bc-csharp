namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using SqrtRatio = Org.BouncyCastle.Crypto.Hash2curve.Impl.SqrtRatio;

/*
 * Interface for a calculator of SqrtRatio
 */
public partial interface ISqrtRatioCalculator {
	/*
	 * he sqrtRatio subroutine of hash2Curve in the field F
	 *
	 * @param u u parameter, element of F
	 * @param v v parameter, element of F, such that v != 0
	 * @return SqrtRatio result
	 */
	global::Org.BouncyCastle.Crypto.Hash2curve.Impl.SqrtRatio SqrtRatio(BigInteger u, BigInteger v);
}

public sealed class ISqrtRatioCalculatorLambda(System.Func<BigInteger, BigInteger, SqrtRatio> body) : ISqrtRatioCalculator {
	public SqrtRatio SqrtRatio(BigInteger a0, BigInteger a1) {
		return body(a0, a1);
	}
}
