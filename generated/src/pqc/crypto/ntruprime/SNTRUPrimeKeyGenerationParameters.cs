namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SNtruPrimeKeyGenerationParameters : KeyGenerationParameters {
	private readonly SNtruPrimeParameters sntrupParams;

	/// <summary>
	/// initialise the generator with a source of randomness
	/// and a strength (in bits).
	/// </summary>
	/// <param name="random">the random byte source.</param>
	/// <param name="sntrupParams">Streamlined NTRU Prime parameters</param>
	public SNtruPrimeKeyGenerationParameters(SecureRandom random, SNtruPrimeParameters sntrupParams) : base(null != random ? random : CryptoServicesRegistrar.SecureRandom, 256) {
		this.sntrupParams = sntrupParams;
	}

	public virtual SNtruPrimeParameters SntrupParams {
		get {
			return sntrupParams;
		}
	}
}
