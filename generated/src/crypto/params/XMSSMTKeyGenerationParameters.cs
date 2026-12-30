namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * XMSS^MT key-pair generation parameters.
 */
public sealed partial class XmssmtKeyGenerationParameters : KeyGenerationParameters {
	private readonly XmssmtParameters xmssmtParameters;

	/*
	 * XMSSMT constructor...
	 *
	 * @param prng   Secure random to use.
	 */
	public XmssmtKeyGenerationParameters(XmssmtParameters xmssmtParameters, SecureRandom prng) : base(prng, -1) {
		this.xmssmtParameters = xmssmtParameters;
	}

	public XmssmtParameters GetParameters() {
		return xmssmtParameters;
	}
}
