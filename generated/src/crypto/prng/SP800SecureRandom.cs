namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;
using IEntropySource = Org.BouncyCastle.Crypto.IEntropySource;
using ISP80090Drbg = Org.BouncyCastle.Crypto.Prng.Drbg.ISP80090Drbg;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SP800SecureRandom : SecureRandom {
	private readonly IDrbgProvider drbgProvider;

	private readonly bool predictionResistant;

	private readonly SecureRandom randomSource;

	private readonly IEntropySource entropySource;

	private ISP80090Drbg drbg;

	internal SP800SecureRandom(SecureRandom randomSource, IEntropySource entropySource, IDrbgProvider drbgProvider, bool predictionResistant) {
		this.randomSource = randomSource;
		this.entropySource = entropySource;
		this.drbgProvider = drbgProvider;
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

	public override string Algorithm {
		get {
			return drbgProvider.GetAlgorithm();
		}
	}

	public override void NextBytes(byte[] bytes) {
		NextBytes(bytes, (byte[])(null));
	}

	/// <summary>Generate a user-specified number of random bytes, passing additional input to the DRBG.</summary>
	/// <param name="bytes">the array to be filled in with random bytes.</param>
	/// <param name="additionalInput">
	/// optional additional input for the DRBG, may be null (cast a literal null to byte[], as
	///                        Java 9 and later also have SecureRandom.nextBytes(byte[], SecureRandomParameters)).
	/// </param>
	public virtual void NextBytes(byte[] bytes, byte[] additionalInput) {
		lock (this) {
			if (drbg == null) {
				drbg = drbgProvider.Get(entropySource);
			}
			// check if a reseed is required...
			if (drbg.Generate(bytes, additionalInput, predictionResistant) < 0) {
				drbg.Reseed(null);
				drbg.Generate(bytes, additionalInput, predictionResistant);
			}
		}
	}

	public override byte[] GenerateSeed(int numBytes) {
		return EntropyUtilities.GenerateSeed(entropySource, numBytes);
	}

	/// <summary>Force a reseed of the DRBG</summary>
	/// <param name="additionalInput">optional additional input</param>
	public virtual void Reseed(byte[] additionalInput) {
		lock (this) {
			if (drbg == null) {
				drbg = drbgProvider.Get(entropySource);
			}
			drbg.Reseed(additionalInput);
		}
	}
}
