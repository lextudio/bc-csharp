namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>base interface for general purpose Digest based byte derivation functions.</summary>
public partial interface IDigestDerivationFunction : IDerivationFunction {
	/// <summary>return the message digest used as the basis for the function</summary>
	IDigest Digest { get; }
}
