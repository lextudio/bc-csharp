namespace Org.BouncyCastle.Pqc.Crypto.Frodo;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <remarks>
/// Deprecated. the standardised FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see FrodoKEMParameters / FrodoKEMParameterSpec). This is the legacy NIST round 3 (unsalted, eFrodoKEM) implementation, retained for backwards compatibility.
/// </remarks>
public partial class FrodoKeyParameters : AsymmetricKeyParameter {
	private FrodoParameters @params;

	public FrodoKeyParameters(bool isPrivate, FrodoParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual FrodoParameters Parameters {
		get {
			return @params;
		}
	}
}
