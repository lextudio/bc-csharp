namespace Org.BouncyCastle.Pqc.Legacy.Hawk;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// Common base for Hawk public and private key parameter classes; carries the
/// <see cref="HawkParameters"/> parameter set the key belongs to.
/// </summary>
public partial class HawkKeyParameters : AsymmetricKeyParameter {
	private readonly HawkParameters @params;

	public HawkKeyParameters(bool isPrivate, HawkParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual HawkParameters Parameters {
		get {
			return @params;
		}
	}
}
