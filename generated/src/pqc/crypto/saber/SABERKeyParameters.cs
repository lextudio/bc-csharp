namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class SaberKeyParameters : AsymmetricKeyParameter {
	private SaberParameters @params;

	public SaberKeyParameters(bool isPrivate, SaberParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual SaberParameters Parameters {
		get {
			return @params;
		}
	}
}
