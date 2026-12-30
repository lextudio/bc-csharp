namespace Org.BouncyCastle.Math.Field;

using Sharpen;

public partial interface IPolynomial {
	int Degree { get; }

	//    BigInteger[] getCoefficients();
	int[] GetExponentsPresent();
}
