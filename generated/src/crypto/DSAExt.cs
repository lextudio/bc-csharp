namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * An "extended" interface for classes implementing DSA-style algorithms, that provides access to
 * the group order.
 */
public partial interface IDsaExt : IDsa {
	/*
	 * Get the order of the group that the r, s values in signatures belong to.
	 */
	BigInteger Order { get; }
}
