namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for an object that can process a PSK identity.</summary>
public partial interface ITlsPskIdentityManager {
	byte[] Hint { get; }

	/// <summary>
	/// Return the pre-shared key for an identity. The key exchange takes a copy, so the array returned is
	/// neither kept nor modified.
	/// </summary>
	/// <param name="identity">the identity the client sent.</param>
	/// <returns>the pre-shared key, or null if the identity is not known.</returns>
	byte[] GetPsk(byte[] identity);
}
