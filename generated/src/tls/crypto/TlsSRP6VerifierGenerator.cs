namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>Base interface for a generator for SRP-6 verifiers.</summary>
public partial interface ITlsSrp6VerifierGenerator {
	/// <summary>Creates a new SRP-6 verifier value.</summary>
	/// <param name="salt">The salt to use, generally should be large and random</param>
	/// <param name="identity">The user's identifying information (eg. username)</param>
	/// <param name="password">The user's password</param>
	/// <returns>A new verifier for use in future SRP authentication</returns>
	BigInteger GenerateVerifier(byte[] salt, byte[] identity, byte[] password);
}

public sealed class TlsSrp6VerifierGeneratorLambda(System.Func<byte[], byte[], byte[], BigInteger> body) : ITlsSrp6VerifierGenerator {
	public BigInteger GenerateVerifier(byte[] a0, byte[] a1, byte[] a2) {
		return body(a0, a1, a2);
	}
}
