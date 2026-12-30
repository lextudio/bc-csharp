namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MLDsaKeyGenerationParameters : KeyGenerationParameters {
	private readonly MLDsaParameters @params;

	public MLDsaKeyGenerationParameters(SecureRandom random, MLDsaParameters mldsaParameters) : base(random, 256) {
		this.@params = mldsaParameters;
	}

	public virtual MLDsaParameters Parameters {
		get {
			return @params;
		}
	}
}
