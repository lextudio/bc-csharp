namespace Org.BouncyCastle.Pqc.Crypto.Frodo;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <remarks>
/// Deprecated. the standardised FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see FrodoKEMParameters / FrodoKEMParameterSpec). This is the legacy NIST round 3 (unsalted, eFrodoKEM) implementation, retained for backwards compatibility.
/// </remarks>
public partial class FrodoKeyGenerationParameters : KeyGenerationParameters {
	private FrodoParameters @params;

	public FrodoKeyGenerationParameters(SecureRandom random, FrodoParameters frodoParameters) : base(random, 256) {
		this.@params = frodoParameters;
	}

	public virtual FrodoParameters Parameters {
		get {
			return @params;
		}
	}
}
