namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class MqomKeyParameters : AsymmetricKeyParameter {
	private readonly MqomParameters @params;

	public MqomKeyParameters(bool isPrivate, MqomParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual MqomParameters Parameters {
		get {
			return @params;
		}
	}
}
