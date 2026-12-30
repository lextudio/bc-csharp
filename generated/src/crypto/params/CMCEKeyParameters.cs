namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/*
 * @deprecated Now believed unsafe to use - will be removed in a future release.
 */
public partial class CmceKeyParameters : AsymmetricKeyParameter {
	private readonly CmceParameters @params;

	public CmceKeyParameters(bool isPrivate, CmceParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual CmceParameters GetParameters() {
		return @params;
	}
}
