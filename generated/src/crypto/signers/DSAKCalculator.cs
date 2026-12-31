namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>Interface define calculators of K values for DSA/ECDSA.</summary>
public partial interface IDsaKCalculator {
	/// <summary>Return true if this calculator is deterministic, false otherwise.</summary>
	/// <returns>true if deterministic, otherwise false.</returns>
	bool IsDeterministic { get; }

	/// <summary>Non-deterministic initialiser.</summary>
	/// <param name="n">the order of the DSA group.</param>
	/// <param name="random">a source of randomness.</param>
	void Init(BigInteger n, SecureRandom random);

	/// <summary>Deterministic initialiser.</summary>
	/// <param name="n">the order of the DSA group.</param>
	/// <param name="d">the DSA private value.</param>
	/// <param name="message">the message being signed.</param>
	void Init(BigInteger n, BigInteger d, byte[] message);

	/// <summary>Return the next valid value of K.</summary>
	/// <returns>a K value.</returns>
	BigInteger NextK();
}
