namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>Abstract class for NTRU key pair.</summary>
public abstract partial class NtruKeyParameters : AsymmetricKeyParameter {
	private readonly NtruParameters @params;

	internal NtruKeyParameters(bool privateKey, NtruParameters @params) : base(privateKey) {
		this.@params = @params;
	}

	/// <summary>Get NTRU parameter set used to generate this key.</summary>
	/// <returns>NTRU parameter set used to generate this key</returns>
	public virtual NtruParameters Parameters {
		get {
			return @params;
		}
	}
}
