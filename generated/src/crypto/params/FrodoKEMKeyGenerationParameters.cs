namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class FrodoKemKeyGenerationParameters : KeyGenerationParameters {
	private readonly FrodoKemParameters @params;

	public FrodoKemKeyGenerationParameters(SecureRandom random, FrodoKemParameters frodoParameters) : base(random, 256) {
		this.@params = frodoParameters;
	}

	public virtual FrodoKemParameters Parameters {
		get {
			return @params;
		}
	}
}
