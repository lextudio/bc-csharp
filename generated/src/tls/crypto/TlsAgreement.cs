namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for ephemeral key agreement calculator.</summary>
public partial interface ITlsAgreement {
	/// <summary>Generate an ephemeral key pair, returning the encoding of the public key.</summary>
	/// <returns>a byte encoding of the public key.</returns>
	/// <remarks>Throws <c>IOException</c> in case of error.</remarks>
	byte[] GenerateEphemeral();

	/// <summary>Pass in the public key for the peer to the agreement calculator.</summary>
	/// <param name="peerValue">a byte encoding of the peer public key.</param>
	/// <remarks>Throws <c>IOException</c> in case of error.</remarks>
	void ReceivePeerValue(byte[] peerValue);

	/// <summary>Calculate the agreed secret based on the calculator's current state.</summary>
	/// <returns>the calculated secret.</returns>
	/// <remarks>Throws <c>IOException</c> in case of error.</remarks>
	ITlsSecret CalculateSecret();
}
