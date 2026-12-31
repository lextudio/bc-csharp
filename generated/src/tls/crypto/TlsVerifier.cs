namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using DigitallySigned = Org.BouncyCastle.Tls.DigitallySigned;

/// <summary>
/// Base interface for a TLS verifier that works with signatures and either raw message digests, or
/// entire messages.
/// </summary>
public partial interface ITlsVerifier {
	ITlsStreamVerifier GetStreamVerifier(DigitallySigned digitallySigned);

	/// <summary>Return true if the passed in signature and hash represent a real signature.</summary>
	/// <param name="digitallySigned">the signature object containing the signature to be verified.</param>
	/// <param name="hash">the hash calculated for the signature.</param>
	/// <returns>true if signature verifies, false otherwise.</returns>
	/// <remarks>Throws <c>IOException</c> in case of an exception verifying signature.</remarks>
	bool VerifyRawSignature(DigitallySigned digitallySigned, byte[] hash);
}
