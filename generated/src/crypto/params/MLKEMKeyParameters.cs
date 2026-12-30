namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class MLKemKeyParameters : AsymmetricKeyParameter {
	private MLKemParameters @params;

	public MLKemKeyParameters(bool isPrivate, MLKemParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual MLKemParameters Parameters {
		get {
			return @params;
		}
	}
}
