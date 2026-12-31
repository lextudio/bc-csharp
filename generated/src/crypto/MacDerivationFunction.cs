namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>base interface for general purpose Mac based byte derivation functions.</summary>
public partial interface IMacDerivationFunction : IDerivationFunction {
	/// <summary>return the MAC used as the basis for the function</summary>
	/// <returns>the Mac.</returns>
	IMac Mac { get; }
}
