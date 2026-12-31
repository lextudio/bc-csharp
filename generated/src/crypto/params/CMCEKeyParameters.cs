namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <remarks>Deprecated. Now believed unsafe to use - will be removed in a future release.</remarks>
public partial class CmceKeyParameters : AsymmetricKeyParameter {
	private readonly CmceParameters @params;

	public CmceKeyParameters(bool isPrivate, CmceParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual CmceParameters Parameters {
		get {
			return @params;
		}
	}
}
