namespace Org.BouncyCastle.Crypto;

using Sharpen;

/*
 * base interface for general purpose Digest based byte derivation functions.
 */
public partial interface IDigestDerivationFunction : IDerivationFunction {
	/*
	 * return the message digest used as the basis for the function
	 */
	IDigest Digest { get; }
}
