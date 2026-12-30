namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class FalconKeyParameters : AsymmetricKeyParameter {
	private readonly FalconParameters @params;

	public FalconKeyParameters(bool isprivate, FalconParameters parameters) : base(isprivate) {
		this.@params = parameters;
	}

	public virtual FalconParameters Parameters {
		get {
			return @params;
		}
	}
}
