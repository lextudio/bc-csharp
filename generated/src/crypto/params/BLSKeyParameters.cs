namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class BlsKeyParameters : AsymmetricKeyParameter {
	private readonly BlsParameters @params;

	public BlsKeyParameters(bool isPrivate, BlsParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual BlsParameters Parameters {
		get {
			return @params;
		}
	}
}
