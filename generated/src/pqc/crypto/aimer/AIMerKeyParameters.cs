namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// Common base for AIMer public and private key parameter classes; carries the
/// <see cref="AIMerParameters"/> parameter set the key belongs to.
/// </summary>
public partial class AIMerKeyParameters : AsymmetricKeyParameter {
	private readonly AIMerParameters @params;

	public AIMerKeyParameters(bool isPrivate, AIMerParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual AIMerParameters Parameters {
		get {
			return @params;
		}
	}
}
