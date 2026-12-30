namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class NtruLPRimeKeyParameters : AsymmetricKeyParameter {
	private readonly NtruLPRimeParameters @params;

	public NtruLPRimeKeyParameters(bool privateKey, NtruLPRimeParameters @params) : base(privateKey) {
		this.@params = @params;
	}

	public virtual NtruLPRimeParameters Parameters {
		get {
			return @params;
		}
	}
}
