namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * A digest calculator, which consumes a stream of data and computes a digest value over it.
 */
public partial interface IPgpDigestCalculator {
	/*
	 * Return the {@link HashAlgorithmTags algorithm number} representing the digest implemented by
	 * this calculator.
	 *
	 * @return the hash algorithm number
	 */
	int GetAlgorithm();

	/*
	 * Returns a stream that will accept data for the purpose of calculating a digest. Use
	 * org.bouncycastle.util.io.TeeOutputStream if you want to accumulate the data on the fly as
	 * well.
	 *
	 * @return an OutputStream that data to be digested can be written to.
	 */
	OutputStream GetOutputStream();

	/*
	 * Return the digest calculated on what has been written to the calculator's output stream.
	 *
	 * @return a digest.
	 */
	byte[] GetDigest();

	/*
	 * Reset the underlying digest calculator
	 */
	void Reset();
}
