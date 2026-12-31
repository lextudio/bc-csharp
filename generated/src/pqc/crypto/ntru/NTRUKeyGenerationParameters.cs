namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>Key generation parameters for NTRU.</summary>
public partial class NtruKeyGenerationParameters : KeyGenerationParameters {
	private readonly NtruParameters ntruParameters;

	/// <summary>Constructor.</summary>
	/// <param name="random">a secure random number generator</param>
	/// <param name="params">an NTRU parameter set</param>
	public NtruKeyGenerationParameters(SecureRandom random, NtruParameters @params) : base(random, 0) {
		// We won't be using strength as the key length differs between public & private key
		this.ntruParameters = @params;
	}

	/// <value>the NTRU parameter set used for this key generation</value>
	public virtual NtruParameters Parameters {
		get {
			return ntruParameters;
		}
	}
}
