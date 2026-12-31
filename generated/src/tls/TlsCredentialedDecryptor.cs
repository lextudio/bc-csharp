namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>Base interface for a class that decrypts TLS secrets.</summary>
public partial interface ITlsCredentialedDecryptor : ITlsCredentials {
	/// <summary>Decrypt the passed in cipher text using the parameters available.</summary>
	/// <param name="cryptoParams">the parameters to use for the decryption.</param>
	/// <param name="ciphertext">the cipher text containing the secret.</param>
	/// <returns>a TLS secret.</returns>
	/// <remarks>Throws <c>IOException</c> on a parsing or decryption error.</remarks>
	ITlsSecret Decrypt(TlsCryptoParameters cryptoParams, byte[] ciphertext);
}
