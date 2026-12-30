namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class MLDsaKeyParameters : AsymmetricKeyParameter {
	private readonly MLDsaParameters @params;

	public MLDsaKeyParameters(bool isPrivate, MLDsaParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual MLDsaParameters Parameters {
		get {
			return @params;
		}
	}
}
