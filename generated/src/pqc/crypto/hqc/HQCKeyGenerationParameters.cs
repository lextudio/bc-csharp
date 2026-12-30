namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class HqcKeyGenerationParameters : KeyGenerationParameters {
	private readonly HqcParameters @params;

	public HqcKeyGenerationParameters(SecureRandom random, HqcParameters @params) : base(random, 256) {
		this.@params = @params;
	}

	public virtual HqcParameters Parameters {
		get {
			return @params;
		}
	}
}
