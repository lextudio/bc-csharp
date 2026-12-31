namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>The basic interface for key encapsulation mechanisms.</summary>
/// <remarks>
/// Deprecated. use <see cref="IEncapsulatedSecretGenerator"/> and <see cref="IEncapsulatedSecretExtractor"/>
/// </remarks>
public partial interface IKeyEncapsulation {
	/// <summary>Initialise the key encapsulation mechanism.</summary>
	void Init(ICipherParameters param);

	/// <summary>Encapsulate a randomly generated session key.</summary>
	ICipherParameters Encrypt(byte[] @out, int outOff, int keyLen);

	/// <summary>Decapsulate an encapsulated session key.</summary>
	ICipherParameters Decrypt(byte[] @in, int inOff, int inLen, int keyLen);
}
