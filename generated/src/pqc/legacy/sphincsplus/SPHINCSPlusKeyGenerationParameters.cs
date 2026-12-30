namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SphincsPlusKeyGenerationParameters : KeyGenerationParameters {
	private readonly SphincsPlusParameters parameters;

	public SphincsPlusKeyGenerationParameters(SecureRandom random, SphincsPlusParameters parameters) : base(random, -1) {
		this.parameters = parameters;
	}

	public virtual SphincsPlusParameters Parameters {
		get {
			return parameters;
		}
	}
}
