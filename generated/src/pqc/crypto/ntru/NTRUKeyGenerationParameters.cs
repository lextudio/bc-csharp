namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Key generation parameters for NTRU.
 */
public partial class NtruKeyGenerationParameters : KeyGenerationParameters {
	private readonly NtruParameters ntruParameters;

	/*
	 * Constructor.
	 *
	 * @param random a secure random number generator
	 * @param params an NTRU parameter set
	 */
	public NtruKeyGenerationParameters(SecureRandom random, NtruParameters @params) : base(random, 0) {
		// We won't be using strength as the key length differs between public & private key
		this.ntruParameters = @params;
	}

	/*
	 * @return the NTRU parameter set used for this key generation
	 */
	public virtual NtruParameters GetParameters() {
		return ntruParameters;
	}
}
