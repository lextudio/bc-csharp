namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class DilithiumKeyGenerationParameters : KeyGenerationParameters {
	private readonly DilithiumParameters @params;

	public DilithiumKeyGenerationParameters(SecureRandom random, DilithiumParameters dilithiumParameters) : base(random, 256) {
		this.@params = dilithiumParameters;
	}

	public virtual DilithiumParameters Parameters {
		get {
			return @params;
		}
	}
}
