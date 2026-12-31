namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class CramerShoupKeyParameters : AsymmetricKeyParameter {
	private CramerShoupParameters @params;

	protected CramerShoupKeyParameters(bool isPrivate, CramerShoupParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual CramerShoupParameters Parameters {
		get {
			return @params;
		}
	}

	public override bool Equals(object obj) {
		if (!(obj is CramerShoupKeyParameters)) {
			return false;
		}
		CramerShoupKeyParameters csKey = (CramerShoupKeyParameters)obj;
		if (@params == null) {
			return csKey.Parameters == null;
		}
		else {
			return @params.Equals(csKey.Parameters);
		}
	}

	public override int GetHashCode() {
		int code = IsPrivate ? 0 : 1;
		if (@params != null) {
			code ^= @params.GetHashCode();
		}
		return code;
	}
}
