namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/*
 * Common base for AIMer public and private key parameter classes; carries the
 * {@link AIMerParameters} parameter set the key belongs to.
 */
public partial class AIMerKeyParameters : AsymmetricKeyParameter {
	private readonly AIMerParameters @params;

	public AIMerKeyParameters(bool isPrivate, AIMerParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual AIMerParameters GetParameters() {
		return @params;
	}
}
