namespace Org.BouncyCastle.Crypto.Parameters;

using Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class LmsKeyGenerationParameters : KeyGenerationParameters {
	private readonly LmsParameters lmsParameters;

	/*
	 * Base constructor - parameters and a source of randomness.
	 *
	 * @param lmsParameters LMS parameter set to use.
	 * @param random   the random byte source.
	 */
	public LmsKeyGenerationParameters(LmsParameters lmsParameters, SecureRandom random) : base(random, LmsParameters.CalculateStrength(lmsParameters)) {
		// TODO: need something for "strength"
		this.lmsParameters = lmsParameters;
	}

	public virtual LmsParameters GetParameters() {
		return lmsParameters;
	}
}
