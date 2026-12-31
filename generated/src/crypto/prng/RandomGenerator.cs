namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;

/// <summary>Generic interface for objects generating random bytes.</summary>
public partial interface IRandomGenerator {
	/// <summary>Add more seed material to the generator.</summary>
	/// <param name="seed">a byte array to be mixed into the generator's state.</param>
	void AddSeedMaterial(byte[] seed);

	/// <summary>Add more seed material to the generator.</summary>
	/// <param name="seed">a long value to be mixed into the generator's state.</param>
	void AddSeedMaterial(long seed);

	/// <summary>Fill bytes with random values.</summary>
	/// <param name="bytes">byte array to be filled.</param>
	void NextBytes(byte[] bytes);

	/// <summary>Fill part of bytes with random values.</summary>
	/// <param name="bytes">byte array to be filled.</param>
	/// <param name="start">index to start filling at.</param>
	/// <param name="len">length of segment to fill.</param>
	void NextBytes(byte[] bytes, int start, int len);
}
