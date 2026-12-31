namespace Org.BouncyCastle.Pqc.Crypto.Smaugt;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// Common base for SMAUG-T public and private key parameter classes; carries
/// the <see cref="SmaugTParameters"/> parameter set the key belongs to.
/// </summary>
public partial class SmaugTKeyParameters : AsymmetricKeyParameter {
	private readonly SmaugTParameters @params;

	public SmaugTKeyParameters(bool isPrivate, SmaugTParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual SmaugTParameters Parameters {
		get {
			return @params;
		}
	}
}
