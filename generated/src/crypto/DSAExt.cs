namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// An "extended" interface for classes implementing DSA-style algorithms, that provides access to
/// the group order.
/// </summary>
public partial interface IDsaExt : IDsa {
	/// <summary>Get the order of the group that the r, s values in signatures belong to.</summary>
	BigInteger Order { get; }
}
