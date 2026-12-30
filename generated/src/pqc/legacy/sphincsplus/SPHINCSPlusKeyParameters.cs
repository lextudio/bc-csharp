namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class SphincsPlusKeyParameters : AsymmetricKeyParameter {
	internal readonly SphincsPlusParameters parameters;

	protected SphincsPlusKeyParameters(bool isPrivate, SphincsPlusParameters parameters) : base(isPrivate) {
		this.parameters = parameters;
	}

	public virtual SphincsPlusParameters Parameters {
		get {
			return parameters;
		}
	}
}
