namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class UovKeyParameters : AsymmetricKeyParameter {
	private readonly UovParameters @params;

	public UovKeyParameters(bool isPrivate, UovParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual UovParameters Parameters {
		get {
			return @params;
		}
	}
}
