namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class SNtruPrimeKeyParameters : AsymmetricKeyParameter {
	private readonly SNtruPrimeParameters @params;

	public SNtruPrimeKeyParameters(bool privateKey, SNtruPrimeParameters @params) : base(privateKey) {
		this.@params = @params;
	}

	public virtual SNtruPrimeParameters Parameters {
		get {
			return @params;
		}
	}
}
