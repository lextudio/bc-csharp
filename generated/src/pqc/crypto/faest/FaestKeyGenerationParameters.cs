namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class FaestKeyGenerationParameters : KeyGenerationParameters {
	private readonly FaestParameters @params;

	public FaestKeyGenerationParameters(SecureRandom random, FaestParameters @params) : base(random, -1) {
		this.@params = @params;
	}

	public virtual FaestParameters Parameters {
		get {
			return @params;
		}
	}
}
