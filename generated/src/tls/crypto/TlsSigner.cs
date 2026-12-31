namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;

/// <summary>Base interface for a TLS signer that works on raw message digests.</summary>
public partial interface ITlsSigner {
	/// <summary>Generate an encoded signature based on the passed in hash.</summary>
	/// <param name="algorithm">the signature algorithm to use.</param>
	/// <param name="hash">the hash calculated for the signature.</param>
	/// <returns>an encoded signature.</returns>
	/// <remarks>Throws <c>IOException</c> in case of an exception processing the hash.</remarks>
	byte[] GenerateRawSignature(SignatureAndHashAlgorithm algorithm, byte[] hash);

	ITlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm);
}
