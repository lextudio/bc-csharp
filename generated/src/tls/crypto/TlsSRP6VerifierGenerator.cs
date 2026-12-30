namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * Base interface for a generator for SRP-6 verifiers.
 */
public partial interface TlsSrp6VerifierGenerator {
	/*
	 * Creates a new SRP-6 verifier value.
	 *
	 * @param salt The salt to use, generally should be large and random
	 * @param identity The user's identifying information (eg. username)
	 * @param password The user's password
	 * @return A new verifier for use in future SRP authentication
	 */
	BigInteger GenerateVerifier(byte[] salt, byte[] identity, byte[] password);
}

public sealed class TlsSrp6VerifierGeneratorLambda(System.Func<byte[], byte[], byte[], BigInteger> body) : TlsSrp6VerifierGenerator {
	public BigInteger GenerateVerifier(byte[] a0, byte[] a1, byte[] a2) {
		return body(a0, a1, a2);
	}
}
