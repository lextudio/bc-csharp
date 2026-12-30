namespace Org.BouncyCastle.Utilities.IO.Pem;

using Sharpen;

/*
 * Base interface for generators of PEM objects.
 */
public partial interface PemObjectGenerator {
	/*
	 * Generate a PEM object.
	 *
	 * @return the generated object.
	 * @throws PemGenerationException on failure.
	 */
	PemObject Generate();
}

public sealed class PemObjectGeneratorLambda(System.Func<PemObject> body) : PemObjectGenerator {
	public PemObject Generate() {
		return body();
	}
}
