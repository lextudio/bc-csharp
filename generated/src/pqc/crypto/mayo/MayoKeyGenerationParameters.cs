namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MayoKeyGenerationParameters : KeyGenerationParameters {
	private readonly MayoParameters @params;

	public MayoKeyGenerationParameters(SecureRandom random, MayoParameters mayoParameters) : base(random, 256) {
		this.@params = mayoParameters;
	}

	public virtual MayoParameters Parameters {
		get {
			return @params;
		}
	}
}
