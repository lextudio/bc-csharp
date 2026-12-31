namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;

/// <summary>
/// A factory for digest algorithms.
/// The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
/// implementation to use for calculating PGP digests.
/// </summary>
public partial interface IPgpDigestCalculatorProvider {
	/// <summary>Construct a new instance of a cryptographic digest.</summary>
	/// <param name="algorithm">
	/// the identifier of the <see cref="IHashAlgorithmTags">digest algorithm</see> to
	///            instantiate.
	/// </param>
	/// <returns>a digest calculator for the specified algorithm.</returns>
	/// <exception cref="PgpException">if an error occurs constructing the specified digest.</exception>
	IPgpDigestCalculator Get(int algorithm);
}

public sealed class IPgpDigestCalculatorProviderLambda(System.Func<int, IPgpDigestCalculator> body) : IPgpDigestCalculatorProvider {
	public IPgpDigestCalculator Get(int a0) {
		return body(a0);
	}
}
