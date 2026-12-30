namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IEncapsulatedSecretExtractor {
	/*
	 * Extract the secret based on the recipient private key.
	 *
	 * @param encapsulation the encapsulated secret.
	 */
	byte[] ExtractSecret(byte[] encapsulation);

	/*
	 * Return the length in bytes of the encapsulation.
	 *
	 * @return length in bytes of an encapsulation for this parameter set.
	 */
	int EncapsulationLength { get; }
}
