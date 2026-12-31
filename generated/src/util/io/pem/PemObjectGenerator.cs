namespace Org.BouncyCastle.Utilities.IO.Pem;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for generators of PEM objects.</summary>
public partial interface IPemObjectGenerator {
	/// <summary>Generate a PEM object.</summary>
	/// <returns>the generated object.</returns>
	/// <exception cref="PemGenerationException">on failure.</exception>
	PemObject Generate();
}

public sealed class PemObjectGeneratorLambda(System.Func<PemObject> body) : IPemObjectGenerator {
	public PemObject Generate() {
		return body();
	}
}
