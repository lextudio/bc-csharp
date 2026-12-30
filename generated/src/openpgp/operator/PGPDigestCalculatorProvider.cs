namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * A factory for digest algorithms.
 * The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
 * implementation to use for calculating PGP digests.
 */
public partial interface IPgpDigestCalculatorProvider {
	/*
	 * Construct a new instance of a cryptographic digest.
	 *
	 * @param algorithm the identifier of the {@link HashAlgorithmTags digest algorithm} to
	 *            instantiate.
	 * @return a digest calculator for the specified algorithm.
	 * @throws PGPException if an error occurs constructing the specified digest.
	 */
	IPgpDigestCalculator Get(int algorithm);
}

public sealed class IPgpDigestCalculatorProviderLambda(System.Func<int, IPgpDigestCalculator> body) : IPgpDigestCalculatorProvider {
	public IPgpDigestCalculator Get(int a0) {
		return body(a0);
	}
}
