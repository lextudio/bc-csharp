namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class ElGamalKeyParameters : AsymmetricKeyParameter {
	private ElGamalParameters @params;

	protected ElGamalKeyParameters(bool isPrivate, ElGamalParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual ElGamalParameters Parameters {
		get {
			return @params;
		}
	}

	public override int GetHashCode() {
		return (@params != null) ? @params.GetHashCode() : 0;
	}

	public override bool Equals(object obj) {
		if (!(obj is ElGamalKeyParameters)) {
			return false;
		}
		ElGamalKeyParameters dhKey = (ElGamalKeyParameters)obj;
		if (@params == null) {
			return dhKey.Parameters == null;
		}
		else {
			return @params.Equals(dhKey.Parameters);
		}
	}
}
