namespace Org.BouncyCastle.Pqc.Crypto.Haetae;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// Common base for HAETAE public and private key parameter classes; carries
/// the <see cref="HaetaeParameters"/> parameter set the key belongs to.
/// </summary>
public partial class HaetaeKeyParameters : AsymmetricKeyParameter {
	private readonly HaetaeParameters @params;

	public HaetaeKeyParameters(bool isPrivate, HaetaeParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual HaetaeParameters Parameters {
		get {
			return @params;
		}
	}
}
