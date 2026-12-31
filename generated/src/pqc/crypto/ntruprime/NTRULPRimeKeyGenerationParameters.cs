namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class NtruLPRimeKeyGenerationParameters : KeyGenerationParameters {
	private readonly NtruLPRimeParameters ntrulprParams;

	/// <summary>
	/// initialise the generator with a source of randomness
	/// and a strength (in bits).
	/// </summary>
	/// <param name="random">the random byte source.</param>
	/// <param name="ntrulprParams">NTRU LPRime parameters</param>
	public NtruLPRimeKeyGenerationParameters(SecureRandom random, NtruLPRimeParameters ntrulprParams) : base(null != random ? random : CryptoServicesRegistrar.SecureRandom, 256) {
		this.ntrulprParams = ntrulprParams;
	}

	public virtual NtruLPRimeParameters NtrulprParams {
		get {
			return ntrulprParams;
		}
	}
}
