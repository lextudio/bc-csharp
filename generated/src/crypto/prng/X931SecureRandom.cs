namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class X931SecureRandom : SecureRandom {
	private readonly bool predictionResistant;

	private readonly SecureRandom randomSource;

	private readonly X931Rng drbg;

	internal X931SecureRandom(SecureRandom randomSource, X931Rng drbg, bool predictionResistant) {
		this.randomSource = randomSource;
		this.drbg = drbg;
		this.predictionResistant = predictionResistant;
	}

	public override void SetSeed(byte[] seed) {
		lock (this) {
			if (randomSource != null) {
				this.randomSource.SetSeed(seed);
			}
		}
	}

	public override void SetSeed(long seed) {
		lock (this) {
			// this will happen when SecureRandom() is created
			if (randomSource != null) {
				this.randomSource.SetSeed(seed);
			}
		}
	}

	public override void NextBytes(byte[] bytes) {
		lock (this) {
			// check if a reseed is required...
			if (drbg.Generate(bytes, predictionResistant) < 0) {
				drbg.Reseed();
				drbg.Generate(bytes, predictionResistant);
			}
		}
	}

	public override byte[] GenerateSeed(int numBytes) {
		return EntropyUtilities.GenerateSeed(drbg.EntropySource, numBytes);
	}
}
