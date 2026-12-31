namespace Org.BouncyCastle.Pqc.Crypto.Snova;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SnovaKeyGenerationParameters : KeyGenerationParameters {
	private readonly SnovaParameters @params;

	public SnovaKeyGenerationParameters(SecureRandom random, SnovaParameters @params) : base(random, -1) {
		// Security parameter not used directly
		this.@params = @params;
	}

	public virtual SnovaParameters Parameters {
		get {
			return @params;
		}
	}
}
