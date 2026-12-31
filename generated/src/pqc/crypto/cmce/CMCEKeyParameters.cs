namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <remarks>
/// Deprecated. the standardised Classic McEliece KEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see org.bouncycastle.crypto.params.CMCEParameters and org.bouncycastle.jcajce.spec.CMCEParameterSpec). This is the legacy NIST round 3 (non-pc, incl. mceliece348864) implementation, retained for backwards compatibility.
/// </remarks>
public partial class CmceKeyParameters : AsymmetricKeyParameter {
	private CmceParameters @params;

	public CmceKeyParameters(bool isPrivate, CmceParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual CmceParameters Parameters {
		get {
			return @params;
		}
	}
}
