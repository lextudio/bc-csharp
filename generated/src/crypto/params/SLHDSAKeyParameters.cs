namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class SlhDsaKeyParameters : AsymmetricKeyParameter {
	private readonly SlhDsaParameters parameters;

	protected SlhDsaKeyParameters(bool isPrivate, SlhDsaParameters parameters) : base(isPrivate) {
		this.parameters = parameters;
	}

	public virtual SlhDsaParameters Parameters {
		get {
			return parameters;
		}
	}
}
