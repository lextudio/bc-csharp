namespace Org.BouncyCastle.Math.Field;

using Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial interface IFiniteField {
	BigInteger Characteristic { get; }

	int Dimension { get; }
}
