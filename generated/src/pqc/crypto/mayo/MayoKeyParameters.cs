namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class MayoKeyParameters : AsymmetricKeyParameter {
	private readonly MayoParameters @params;

	public MayoKeyParameters(bool isPrivate, MayoParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual MayoParameters Parameters {
		get {
			return @params;
		}
	}
}
