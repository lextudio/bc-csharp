namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * base interface for general purpose Mac based byte derivation functions.
 */
public partial interface IMacDerivationFunction : IDerivationFunction {
	/*
	 * return the MAC used as the basis for the function
	 *
	 * @return the Mac.
	 */
	IMac Mac { get; }
}
