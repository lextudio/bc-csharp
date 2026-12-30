namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class HqcKeyParameters : AsymmetricKeyParameter {
	private readonly HqcParameters @params;

	public HqcKeyParameters(bool isPrivate, HqcParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual HqcParameters Parameters {
		get {
			return @params;
		}
	}
}
