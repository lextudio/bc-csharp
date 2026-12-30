namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/*
 * Abstract class for NTRU key pair.
 */
public abstract partial class NtruKeyParameters : AsymmetricKeyParameter {
	private readonly NtruParameters @params;

	internal NtruKeyParameters(bool privateKey, NtruParameters @params) : base(privateKey) {
		this.@params = @params;
	}

	/*
	 * Get NTRU parameter set used to generate this key.
	 *
	 * @return NTRU parameter set used to generate this key
	 */
	public virtual NtruParameters Parameters {
		get {
			return @params;
		}
	}
}
