namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class Ed25519KeyGenerationParameters : KeyGenerationParameters {
	public Ed25519KeyGenerationParameters(SecureRandom random) : base(random, 256) {
	}
}
