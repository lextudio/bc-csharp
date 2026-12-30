namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;

/*
 * Generic interface for objects generating random bytes.
 */
public partial interface IRandomGenerator {
	/*
	 * Add more seed material to the generator.
	 *
	 * @param seed a byte array to be mixed into the generator's state.
	 */
	void AddSeedMaterial(byte[] seed);

	/*
	 * Add more seed material to the generator.
	 *
	 * @param seed a long value to be mixed into the generator's state.
	 */
	void AddSeedMaterial(long seed);

	/*
	 * Fill bytes with random values.
	 *
	 * @param bytes byte array to be filled.
	 */
	void NextBytes(byte[] bytes);

	/*
	 * Fill part of bytes with random values.
	 *
	 * @param bytes byte array to be filled.
	 * @param start index to start filling at.
	 * @param len length of segment to fill.
	 */
	void NextBytes(byte[] bytes, int start, int len);
}
