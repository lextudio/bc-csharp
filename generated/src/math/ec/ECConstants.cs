namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial interface IECConstants {
	public static readonly BigInteger ZERO = BigInteger.ValueOf(0);

	public static readonly BigInteger ONE = BigInteger.ValueOf(1);

	public static readonly BigInteger TWO = BigInteger.ValueOf(2);

	public static readonly BigInteger THREE = BigInteger.ValueOf(3);

	public static readonly BigInteger FOUR = BigInteger.ValueOf(4);

	public static readonly BigInteger EIGHT = BigInteger.ValueOf(8);
}
