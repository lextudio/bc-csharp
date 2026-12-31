namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IEncapsulatedSecretGenerator {
	/// <summary>Generate secret/encapsulation based on the recipient public key.</summary>
	/// <returns>An SecretWithEncapsulation derived from the recipient public key.</returns>
	ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey);
}

public sealed class IEncapsulatedSecretGeneratorLambda(System.Func<AsymmetricKeyParameter, ISecretWithEncapsulation> body) : IEncapsulatedSecretGenerator {
	public ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter a0) {
		return body(a0);
	}
}
