namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class FalconKeyGenerationParameters : KeyGenerationParameters {
	private readonly FalconParameters @params;

	public FalconKeyGenerationParameters(SecureRandom random, FalconParameters parameters) : base(random, 320) {
		this.@params = parameters;
	}

	public virtual FalconParameters Parameters {
		get {
			return this.@params;
		}
	}
}
