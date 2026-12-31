namespace Org.BouncyCastle.Crypto.Prng.Drbg;

using Org.BouncyCastle.Sharpen;

/// <summary>Interface to SP800-90A deterministic random bit generators.</summary>
public partial interface ISP80090Drbg {
	/// <summary>Return the block size of the DRBG.</summary>
	/// <returns>the block size (in bits) produced by each round of the DRBG.</returns>
	int BlockSize { get; }

	/// <summary>Populate a passed in array with random data.</summary>
	/// <param name="output">output array for generated bits.</param>
	/// <param name="additionalInput">additional input to be added to the DRBG in this step.</param>
	/// <param name="predictionResistant">true if a reseed should be forced, false otherwise.</param>
	/// <returns>number of bits generated, -1 if a reseed required.</returns>
	int Generate(byte[] output, byte[] additionalInput, bool predictionResistant);

	/// <summary>Reseed the DRBG.</summary>
	/// <param name="additionalInput">additional input to be added to the DRBG in this step.</param>
	void Reseed(byte[] additionalInput);
}
