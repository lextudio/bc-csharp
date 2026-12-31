namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial interface IECConstants {
	public static readonly BigInteger Zero = BigInteger.ValueOf(0);

	public static readonly BigInteger One = BigInteger.ValueOf(1);

	public static readonly BigInteger Two = BigInteger.ValueOf(2);

	public static readonly BigInteger Three = BigInteger.ValueOf(3);

	public static readonly BigInteger Four = BigInteger.ValueOf(4);

	public static readonly BigInteger Eight = BigInteger.ValueOf(8);
}
