namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;
using IEntropySource = Org.BouncyCastle.Crypto.IEntropySource;
using IEntropySourceProvider = Org.BouncyCastle.Crypto.IEntropySourceProvider;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * An EntropySourceProvider where entropy generation is based on a SecureRandom output using SecureRandom.generateSeed().
 */
public partial class BasicEntropySourceProvider : IEntropySourceProvider {
	private readonly SecureRandom _sr;

	private readonly bool _predictionResistant;

	/*
	 * Create a entropy source provider based on the passed in SecureRandom.
	 *
	 * @param random the SecureRandom to base EntropySource construction on.
	 * @param isPredictionResistant boolean indicating if the SecureRandom is based on prediction resistant entropy or not (true if it is).
	 */
	public BasicEntropySourceProvider(SecureRandom random, bool isPredictionResistant) {
		_sr = random;
		_predictionResistant = isPredictionResistant;
	}

	internal sealed class IEntropySource_1 : IEntropySource {
		internal IEntropySource_1(BasicEntropySourceProvider outer_, int val_bitsRequired) {
			this.outer_ = outer_;
			this.val_bitsRequired = val_bitsRequired;
		}

		public bool IsPredictionResistant {
			get {
				return outer_._predictionResistant;
			}
		}

		public byte[] GetEntropy() {
			// is the RNG regarded as useful for seeding?
			if (outer_._sr is SP800SecureRandom || outer_._sr is X931SecureRandom) {
				byte[] rv = new byte[(val_bitsRequired + 7) / 8];
				outer_._sr.NextBytes(rv);
				return rv;
			}
			return outer_._sr.GenerateSeed((val_bitsRequired + 7) / 8);
		}

		public int EntropySize {
			get {
				return val_bitsRequired;
			}
		}

		internal readonly int val_bitsRequired;

		internal readonly BasicEntropySourceProvider outer_;
	}

	/*
	 * Return an entropy source that will create bitsRequired bits of entropy on
	 * each invocation of getEntropy().
	 *
	 * @param bitsRequired size (in bits) of entropy to be created by the provided source.
	 * @return an EntropySource that generates bitsRequired bits of entropy on each call to its getEntropy() method.
	 */
	public virtual IEntropySource Get(int bitsRequired) {
		return new IEntropySource_1(this, bitsRequired);
	}
}
