namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IEncapsulatedSecretGenerator {
	/*
	 * Generate secret/encapsulation based on the recipient public key.
	 *
	 * @return An SecretWithEncapsulation derived from the recipient public key.
	 */
	ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey);
}

public sealed class IEncapsulatedSecretGeneratorLambda(System.Func<AsymmetricKeyParameter, ISecretWithEncapsulation> body) : IEncapsulatedSecretGenerator {
	public ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter a0) {
		return body(a0);
	}
}
