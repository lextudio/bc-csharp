namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class BikeKeyGenerationParameters : KeyGenerationParameters {
	private BikeParameters @params;

	public BikeKeyGenerationParameters(SecureRandom random, BikeParameters @params) : base(random, 256) {
		this.@params = @params;
	}

	public virtual BikeParameters Parameters {
		get {
			return @params;
		}
	}
}
