namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>XMSS^MT key-pair generation parameters.</summary>
public sealed partial class XmssmtKeyGenerationParameters : KeyGenerationParameters {
	private readonly XmssmtParameters xmssmtParameters;

	/// <summary>XMSSMT constructor...</summary>
	/// <param name="prng">Secure random to use.</param>
	public XmssmtKeyGenerationParameters(XmssmtParameters xmssmtParameters, SecureRandom prng) : base(prng, -1) {
		this.xmssmtParameters = xmssmtParameters;
	}

	public XmssmtParameters Parameters {
		get {
			return xmssmtParameters;
		}
	}
}
