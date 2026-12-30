namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Source provider for SecureRandom implementations.
 */
public partial interface ISecureRandomProvider {
	/*
	 * Return a SecureRandom instance.
	 * @return a SecureRandom
	 */
	SecureRandom Get();
}

public sealed class ISecureRandomProviderLambda(System.Func<SecureRandom> body) : ISecureRandomProvider {
	public SecureRandom Get() {
		return body();
	}
}
