namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// The basic interface that basic Diffie-Hellman implementations
/// conforms to.
/// </summary>
public partial interface IBasicAgreement {
	/// <summary>initialise the agreement engine.</summary>
	void Init(ICipherParameters param);

	/// <summary>return the field size for the agreement algorithm in bytes.</summary>
	int FieldSize { get; }

	/// <summary>
	/// given a public key from a given party calculate the next
	/// message in the agreement sequence.
	/// </summary>
	BigInteger CalculateAgreement(ICipherParameters pubKey);
}
