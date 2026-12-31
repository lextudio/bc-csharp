namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class FrodoKemKeyParameters : AsymmetricKeyParameter {
	private readonly FrodoKemParameters @params;

	public FrodoKemKeyParameters(bool isPrivate, FrodoKemParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual FrodoKemParameters Parameters {
		get {
			return @params;
		}
	}
}
