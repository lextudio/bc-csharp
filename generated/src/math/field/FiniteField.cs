namespace Org.BouncyCastle.Math.Field;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial interface IFiniteField {
	BigInteger Characteristic { get; }

	int Dimension { get; }
}
