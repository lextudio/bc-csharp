namespace Org.BouncyCastle.Pqc.Legacy.Hawk;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Key generation parameters for Hawk. Carries the source of randomness and the
 * selected {@link HawkParameters} parameter set.
 */
public partial class HawkKeyGenerationParameters : KeyGenerationParameters {
	private readonly HawkParameters @params;

	public HawkKeyGenerationParameters(SecureRandom random, HawkParameters @params) : base(random, 256) {
		this.@params = @params;
	}

	public virtual HawkParameters GetParameters() {
		return @params;
	}
}
