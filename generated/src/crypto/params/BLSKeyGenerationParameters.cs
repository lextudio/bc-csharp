namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class BlsKeyGenerationParameters : KeyGenerationParameters {
	private readonly BlsParameters @params;

	public BlsKeyGenerationParameters(SecureRandom random, BlsParameters blsParameters) : base(random, 256) {
		this.@params = blsParameters;
	}

	public virtual BlsParameters Parameters {
		get {
			return @params;
		}
	}
}
