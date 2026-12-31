namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// AEAD Algorithm IDs.
/// RFC9580 (OpenPGP) defines IDs 1 through 3, while LibrePGP only defines 1 and 2.
/// Further, the use of AEAD differs between OpenPGP and LibrePGP.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-aead-algorithms"/>
/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#name-encryption-modes"/>
public partial interface IAeadAlgorithmTags {
	/// <summary>EAX with 16-bit nonce/IV and 16-bit auth tag length.</summary>
	public const int Eax = 1;

	/// <summary>
	/// OCB with 15-bit nonce/IV and 16-bit auth tag length.
	/// RFC9580-compliant implementations MUST implement OCB.
	/// </summary>
	public const int Ocb = 2;

	/// <summary>
	/// GCM with 12-bit nonce/IV and 16-bit auth tag length.
	/// OpenPGP only.
	/// </summary>
	public const int Gcm = 3;
}
