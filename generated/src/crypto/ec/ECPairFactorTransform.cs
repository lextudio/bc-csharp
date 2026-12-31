namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial interface IECPairFactorTransform : IECPairTransform {
	/// <summary>Return the last value used to calculated a transform.</summary>
	/// <value>a BigInteger representing the last transform value used.</value>
	BigInteger TransformValue { get; }
}
