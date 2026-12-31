namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A master key capable of the KGC user-key extraction for an identity-based
/// signature scheme: deriving a user's signature private key from the user's
/// identity (GM/T 0044.2-2016 for SM9, where the signature private-key
/// generation function identifier hid is applied internally).
/// </summary>
/// <seealso cref="ISm9EncUserKeyParametersGenerator"/>
public partial interface ISm9SigUserKeyParametersGenerator {
	/// <summary>
	/// Derive the signature private key of the user identified by <c>identity</c>, a
	/// deterministic KGC operation - the same master key and identity always
	/// yield the same user key.
	/// </summary>
	/// <param name="identity">the user's identity.</param>
	/// <returns>the user's signature private key.</returns>
	Sm9SigPrivateKeyParameters GenerateUserKey(byte[] identity);
}

public sealed class ISm9SigUserKeyParametersGeneratorLambda(System.Func<byte[], Sm9SigPrivateKeyParameters> body) : ISm9SigUserKeyParametersGenerator {
	public Sm9SigPrivateKeyParameters GenerateUserKey(byte[] a0) {
		return body(a0);
	}
}
