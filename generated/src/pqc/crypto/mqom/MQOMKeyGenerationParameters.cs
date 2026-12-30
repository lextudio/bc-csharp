namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MqomKeyGenerationParameters : KeyGenerationParameters {
	private readonly MqomParameters @params;

	public MqomKeyGenerationParameters(SecureRandom random, MqomParameters mqomParameters) : base(random, mqomParameters.GetSecurityBits()) {
		this.@params = mqomParameters;
	}

	public virtual MqomParameters GetParameters() {
		return @params;
	}
}
