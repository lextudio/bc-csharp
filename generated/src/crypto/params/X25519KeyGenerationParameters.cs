namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class X25519KeyGenerationParameters : KeyGenerationParameters {
	public X25519KeyGenerationParameters(SecureRandom random) : base(random, 255) {
	}
}
