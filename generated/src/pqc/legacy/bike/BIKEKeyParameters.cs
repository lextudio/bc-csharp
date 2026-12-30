namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class BikeKeyParameters : AsymmetricKeyParameter {
	private BikeParameters @params;

	public BikeKeyParameters(bool isPrivate, BikeParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual BikeParameters Parameters {
		get {
			return @params;
		}
	}
}
