namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class PicnicKeyParameters : AsymmetricKeyParameter {
	internal readonly PicnicParameters parameters;

	public PicnicKeyParameters(bool isPrivate, PicnicParameters parameters) : base(isPrivate) {
		this.parameters = parameters;
	}

	public virtual PicnicParameters Parameters {
		get {
			return parameters;
		}
	}
}
