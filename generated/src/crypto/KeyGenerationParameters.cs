namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>The base class for parameters to key generators.</summary>
public partial class KeyGenerationParameters {
	private SecureRandom random;

	private int strength;

	/// <summary>
	/// initialise the generator with a source of randomness
	/// and a strength (in bits).
	/// </summary>
	/// <param name="random">the random byte source.</param>
	/// <param name="strength">the size, in bits, of the keys we want to produce.</param>
	public KeyGenerationParameters(SecureRandom random, int strength) {
		this.random = CryptoServicesRegistrar.GetSecureRandom(random);
		this.strength = strength;
	}

	/// <summary>
	/// return the random source associated with this
	/// generator.
	/// </summary>
	/// <returns>the generators random source.</returns>
	public virtual SecureRandom Random {
		get {
			return random;
		}
	}

	/// <summary>return the bit strength for keys produced by this generator,</summary>
	/// <returns>the strength of the keys this generator produces (in bits).</returns>
	public virtual int Strength {
		get {
			return strength;
		}
	}
}
