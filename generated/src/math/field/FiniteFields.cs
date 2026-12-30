namespace Org.BouncyCastle.Math.Field;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

public abstract partial class FiniteFields {
	internal static readonly IFiniteField GF_2 = new PrimeField(BigInteger.ValueOf(2));

	internal static readonly IFiniteField GF_3 = new PrimeField(BigInteger.ValueOf(3));

	public static IPolynomialExtensionField GetBinaryExtensionField(int[] exponents) {
		if (exponents[0] != 0) {
			throw new System.ArgumentException("Irreducible polynomials in GF(2) must have constant term");
		}
		for (int i = 1; i < exponents.Length; ++i) {
			if (exponents[i] <= exponents[i - 1]) {
				throw new System.ArgumentException("Polynomial exponents must be monotonically increasing");
			}
		}
		return new GenericPolynomialExtensionField(GF_2, new GF2Polynomial(exponents));
	}

	//    public static PolynomialExtensionField getTernaryExtensionField(Term[] terms)
	//    {
	//        return new GenericPolynomialExtensionField(GF_3, new GF3Polynomial(terms));
	//    }
	public static IFiniteField GetPrimeField(BigInteger characteristic) {
		int bitLength = characteristic.BitLength();
		if (characteristic.Signum() <= 0 || bitLength < 2) {
			throw new System.ArgumentException("'characteristic' must be >= 2");
		}
		if (bitLength < 3) {
			switch (BigIntegers.IntValueExact(characteristic)) {
			case 2:
				return GF_2;
			case 3:
				return GF_3;
			}
		}
		return new PrimeField(characteristic);
	}
}
