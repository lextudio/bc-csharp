namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MLKemKeyGenerationParameters : KeyGenerationParameters {
	private readonly MLKemParameters @params;

	public MLKemKeyGenerationParameters(SecureRandom random, MLKemParameters mlkemParameters) : base(random, 256) {
		this.@params = mlkemParameters;
	}

	public virtual MLKemParameters Parameters {
		get {
			return @params;
		}
	}
}
