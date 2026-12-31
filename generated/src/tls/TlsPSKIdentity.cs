namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Processor interface for a PSK identity.</summary>
public partial interface ITlsPskIdentity {
	void SkipIdentityHint();

	void NotifyIdentityHint(byte[] psk_identity_hint);

	byte[] PskIdentity { get; }

	/// <summary>
	/// Return the pre-shared key. The key exchange takes a copy, so the array returned is neither kept nor
	/// modified.
	/// </summary>
	/// <value>the pre-shared key.</value>
	byte[] Psk { get; }
}
