namespace Org.BouncyCastle.Pqc.Crypto.Xwing;

using Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class XWingKeyGenerationParameters : KeyGenerationParameters {
	public XWingKeyGenerationParameters(SecureRandom random) : base(random, 128) {
	}
}
