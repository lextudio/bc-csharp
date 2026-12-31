namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;

/// <summary>Support interface for generating a signature based on our private credentials.</summary>
public partial interface ITlsCredentialedSigner : ITlsCredentials {
	/// <summary>Generate a signature against the passed in hash.</summary>
	/// <param name="hash">a message digest calculated across the message the signature is to apply to.</param>
	/// <returns>an encoded signature.</returns>
	/// <remarks>
	/// Throws <c>IOException</c> if the hash cannot be processed, or there is an issue with the private credentials.
	/// </remarks>
	byte[] GenerateRawSignature(byte[] hash);

	/// <summary>Return the algorithm IDs for the signature algorithm and the associated hash it uses.</summary>
	/// <returns>the full algorithm details for the signature.</returns>
	global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm SignatureAndHashAlgorithm { get; }

	ITlsStreamSigner StreamSigner { get; }
}
