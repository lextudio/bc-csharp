namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SNtruPrimeKeyGenerationParameters : KeyGenerationParameters {
	private readonly SNtruPrimeParameters sntrupParams;

	/*
	 * initialise the generator with a source of randomness
	 * and a strength (in bits).
	 *
	 * @param random   the random byte source.
	 * @param sntrupParams   Streamlined NTRU Prime parameters
	 */
	public SNtruPrimeKeyGenerationParameters(SecureRandom random, SNtruPrimeParameters sntrupParams) : base(null != random ? random : CryptoServicesRegistrar.GetSecureRandom(), 256) {
		this.sntrupParams = sntrupParams;
	}

	public virtual SNtruPrimeParameters GetSntrupParams() {
		return sntrupParams;
	}
}
