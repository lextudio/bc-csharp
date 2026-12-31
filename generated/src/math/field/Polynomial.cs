namespace Org.BouncyCastle.Math.Field;

using Org.BouncyCastle.Sharpen;

public partial interface IPolynomial {
	int Degree { get; }

	//    BigInteger[] getCoefficients();
	int[] ExponentsPresent { get; }
}
