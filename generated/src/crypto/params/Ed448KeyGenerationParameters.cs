namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class Ed448KeyGenerationParameters : KeyGenerationParameters {
	public Ed448KeyGenerationParameters(SecureRandom random) : base(random, 448) {
	}
}
