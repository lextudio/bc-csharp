namespace Org.BouncyCastle.Pqc.Legacy.Hawk;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/*
 * Common base for Hawk public and private key parameter classes; carries the
 * {@link HawkParameters} parameter set the key belongs to.
 */
public partial class HawkKeyParameters : AsymmetricKeyParameter {
	private readonly HawkParameters @params;

	public HawkKeyParameters(bool isPrivate, HawkParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual HawkParameters GetParameters() {
		return @params;
	}
}
