namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SaberKeyGenerationParameters : KeyGenerationParameters {
	private SaberParameters @params;

	public SaberKeyGenerationParameters(SecureRandom random, SaberParameters saberParameters) : base(random, 256) {
		this.@params = saberParameters;
	}

	public virtual SaberParameters Parameters {
		get {
			return @params;
		}
	}
}
