namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SDitHKeyGenerationParameters : KeyGenerationParameters {
	private readonly SDitHParameters @params;

	public SDitHKeyGenerationParameters(SecureRandom random, SDitHParameters @params) : base(random, 256) {
		this.@params = @params;
	}

	public virtual SDitHParameters Parameters {
		get {
			return @params;
		}
	}
}
