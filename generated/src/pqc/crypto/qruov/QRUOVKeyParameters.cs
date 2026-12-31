namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// Common base for QR-UOV public and private key parameter classes; carries the
/// <see cref="QruovParameters"/> parameter set the key belongs to.
/// </summary>
public partial class QruovKeyParameters : AsymmetricKeyParameter {
	private readonly QruovParameters @params;

	public QruovKeyParameters(bool isPrivate, QruovParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual QruovParameters Parameters {
		get {
			return @params;
		}
	}
}
