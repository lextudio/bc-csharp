namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * XMSS key-pair generation parameters.
 */
public sealed partial class XmssKeyGenerationParameters : KeyGenerationParameters {
	private readonly XmssParameters xmssParameters;

	/*
	 * XMSSMT constructor...
	 *
	 * @param prng   Secure random to use.
	 */
	public XmssKeyGenerationParameters(XmssParameters xmssParameters, SecureRandom prng) : base(prng, -1) {
		this.xmssParameters = xmssParameters;
	}

	public XmssParameters GetParameters() {
		return xmssParameters;
	}
}
