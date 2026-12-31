namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

/// <summary>
/// KDF1 generator for derived keys and ivs as defined by IEEE P1363a/ISO 18033
///
/// This implementation is based on ISO 18033/IEEE P1363a.
/// </summary>
public partial class Kdf1BytesGenerator : BaseKdfBytesGenerator {
	/// <summary>Construct a KDF1 byte generator.</summary>
	/// <param name="digest">the digest to be used as the source of derived keys.</param>
	public Kdf1BytesGenerator(IDigest digest) : base(0, digest) {
	}
}
