namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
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
		if (!lmsParameters.UsesOneHashFunction()) {
			throw new System.ArgumentException("LMS tree and LM-OTS parameter sets must use the same hash function (SP 800-208 sec. 4)", nameof(lmsParameters));
		}
		this.lmsParameters = lmsParameters;
	}

	public virtual LmsParameters GetParameters() {
		return lmsParameters;
	}
}
