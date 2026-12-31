namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>Source provider for SecureRandom implementations.</summary>
public partial interface ISecureRandomProvider {
	/// <summary>Return a SecureRandom instance.</summary>
	/// <returns>a SecureRandom</returns>
	SecureRandom Get();
}

public sealed class ISecureRandomProviderLambda(System.Func<SecureRandom> body) : ISecureRandomProvider {
	public SecureRandom Get() {
		return body();
	}
}
