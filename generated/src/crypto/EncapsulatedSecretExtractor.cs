namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IEncapsulatedSecretExtractor {
	/// <summary>Extract the secret based on the recipient private key.</summary>
	/// <param name="encapsulation">the encapsulated secret.</param>
	byte[] ExtractSecret(byte[] encapsulation);

	/// <summary>Return the length in bytes of the encapsulation.</summary>
	/// <returns>length in bytes of an encapsulation for this parameter set.</returns>
	int EncapsulationLength { get; }
}
