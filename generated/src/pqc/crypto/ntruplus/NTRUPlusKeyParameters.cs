namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class NtruPlusKeyParameters : AsymmetricKeyParameter {
	private readonly NtruPlusParameters @params;

	public NtruPlusKeyParameters(bool isPrivate, NtruPlusParameters @params) : base(isPrivate) {
		this.@params = @params;
	}

	public virtual NtruPlusParameters Parameters {
		get {
			return @params;
		}
	}
}
