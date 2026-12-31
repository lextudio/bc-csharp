namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for thread safe signature verified objects.</summary>
public partial interface IPgpSignatureVerifier {
	/// <summary>Return the signature type.</summary>
	/// <value>signature type.</value>
	int SignatureType { get; }

	/// <summary>Return if the signature verifies or not.</summary>
	/// <value>true if verifies, false otherwise.</value>
	/// <exception cref="PgpException">on signature processing failure.</exception>
	bool IsVerified { get; }
}
