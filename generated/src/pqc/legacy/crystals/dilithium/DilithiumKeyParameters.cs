namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class DilithiumKeyParameters : AsymmetricKeyParameter {
	private readonly DilithiumParameters @params;

	public DilithiumKeyParameters(bool isPrivate, DilithiumParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual DilithiumParameters Parameters {
		get {
			return @params;
		}
	}
}
