namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IEntropySourceProvider = Org.BouncyCastle.Crypto.IEntropySourceProvider;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class X931SecureRandomBuilder {
	private SecureRandom random;

	// JDK 1.1 complains on final.
	private IEntropySourceProvider entropySourceProvider;

	private byte[] dateTimeVector;

	/*
	 * Basic constructor, creates a builder using an EntropySourceProvider based on the default SecureRandom with
	 * predictionResistant set to false.
	 * <p>
	 * Any SecureRandom created from a builder constructed like this will make use of input passed to SecureRandom.setSeed() if
	 * the default SecureRandom does for its generateSeed() call.
	 * </p>
	 */
	public X931SecureRandomBuilder() : this(CryptoServicesRegistrar.GetSecureRandom(), false) {
	}

	/*
	 * Construct a builder with an EntropySourceProvider based on the passed in SecureRandom and the passed in value
	 * for prediction resistance.
	 * <p>
	 * Any SecureRandom created from a builder constructed like this will make use of input passed to SecureRandom.setSeed() if
	 * the passed in SecureRandom does for its generateSeed() call.
	 * </p>
	 * @param entropySource
	 * @param predictionResistant
	 */
	public X931SecureRandomBuilder(SecureRandom entropySource, bool predictionResistant) {
		this.random = entropySource;
		this.entropySourceProvider = new BasicEntropySourceProvider(random, predictionResistant);
	}

	/*
	 * Create a builder which makes creates the SecureRandom objects from a specified entropy source provider.
	 * <p>
	 * <b>Note:</b> If this constructor is used any calls to setSeed() in the resulting SecureRandom will be ignored.
	 * </p>
	 * @param entropySourceProvider a provider of EntropySource objects.
	 */
	public X931SecureRandomBuilder(IEntropySourceProvider entropySourceProvider) {
		this.random = null;
		this.entropySourceProvider = entropySourceProvider;
	}

	public virtual X931SecureRandomBuilder SetDateTimeVector(byte[] dateTimeVector) {
		this.dateTimeVector = Arrays.Clone(dateTimeVector);
		return this;
	}

	/*
	 * Construct a X9.31 secure random generator using the passed in engine and key. If predictionResistant is true the
	 * generator will be reseeded on each request.
	 *
	 * @param engine a block cipher to use as the operator.
	 * @param key the block cipher key to initialise engine with.
	 * @param predictionResistant true if engine to be reseeded on each use, false otherwise.
	 * @return a SecureRandom.
	 */
	public virtual X931SecureRandom Build(IBlockCipher engine, KeyParameter key, bool predictionResistant) {
		if (dateTimeVector == null) {
			dateTimeVector = new byte[engine.GetBlockSize()];
			Pack.LongToBigEndian(JavaSystem.CurrentTimeMillis(), dateTimeVector, 0);
		}
		engine.Init(true, key);
		return new X931SecureRandom(random, new X931Rng(engine, dateTimeVector, entropySourceProvider.Get(engine.GetBlockSize() * 8)), predictionResistant);
	}
}
