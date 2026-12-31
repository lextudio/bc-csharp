namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MqomKeyGenerationParameters : KeyGenerationParameters {
	private readonly MqomParameters @params;

	public MqomKeyGenerationParameters(SecureRandom random, MqomParameters mqomParameters) : base(random, mqomParameters.SecurityBits) {
		this.@params = mqomParameters;
	}

	public virtual MqomParameters Parameters {
		get {
			return @params;
		}
	}
}
