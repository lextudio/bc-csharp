namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>XMSS key-pair generation parameters.</summary>
public sealed partial class XmssKeyGenerationParameters : KeyGenerationParameters {
	private readonly XmssParameters xmssParameters;

	/// <summary>XMSSMT constructor...</summary>
	/// <param name="prng">Secure random to use.</param>
	public XmssKeyGenerationParameters(XmssParameters xmssParameters, SecureRandom prng) : base(prng, -1) {
		this.xmssParameters = xmssParameters;
	}

	public XmssParameters Parameters {
		get {
			return xmssParameters;
		}
	}
}
