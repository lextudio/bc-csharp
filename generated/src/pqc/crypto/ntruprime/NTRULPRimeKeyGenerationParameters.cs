namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class NtruLPRimeKeyGenerationParameters : KeyGenerationParameters {
	private readonly NtruLPRimeParameters ntrulprParams;

	/*
	 * initialise the generator with a source of randomness
	 * and a strength (in bits).
	 *
	 * @param random   the random byte source.
	 * @param ntrulprParams   NTRU LPRime parameters
	 */
	public NtruLPRimeKeyGenerationParameters(SecureRandom random, NtruLPRimeParameters ntrulprParams) : base(null != random ? random : CryptoServicesRegistrar.GetSecureRandom(), 256) {
		this.ntrulprParams = ntrulprParams;
	}

	public virtual NtruLPRimeParameters GetNtrulprParams() {
		return ntrulprParams;
	}
}
