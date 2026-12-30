namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class DsaKeyParameters : AsymmetricKeyParameter {
	private DsaParameters @params;

	public DsaKeyParameters(bool isPrivate, DsaParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual DsaParameters Parameters {
		get {
			return @params;
		}
	}
}
