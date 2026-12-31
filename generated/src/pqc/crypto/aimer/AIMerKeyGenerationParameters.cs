namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class AIMerKeyGenerationParameters : KeyGenerationParameters {
	private readonly AIMerParameters @params;

	public AIMerKeyGenerationParameters(SecureRandom random, AIMerParameters @params) : base(random, 256) {
		this.@params = @params;
	}

	public virtual AIMerParameters Parameters {
		get {
			return @params;
		}
	}
}
