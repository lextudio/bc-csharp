namespace Org.BouncyCastle.Pqc.Crypto.Smaugt;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SmaugTKeyGenerationParameters : KeyGenerationParameters {
	private readonly SmaugTParameters @params;

	public SmaugTKeyGenerationParameters(SecureRandom random, SmaugTParameters smaugTParameters) : base(random, 256) {
		this.@params = smaugTParameters;
	}

	public virtual SmaugTParameters Parameters {
		get {
			return @params;
		}
	}
}
