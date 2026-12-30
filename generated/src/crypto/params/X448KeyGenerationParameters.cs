namespace Org.BouncyCastle.Crypto.Parameters;

using Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class X448KeyGenerationParameters : KeyGenerationParameters {
	public X448KeyGenerationParameters(SecureRandom random) : base(random, 448) {
	}
}
