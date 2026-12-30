namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial interface IECPairFactorTransform : IECPairTransform {
	/*
	 * Return the last value used to calculated a transform.
	 *
	 * @return a BigInteger representing the last transform value used.
	 */
	BigInteger GetTransformValue();
}
