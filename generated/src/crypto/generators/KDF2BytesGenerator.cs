namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

/// <summary>
/// KDF2 generator for derived keys and ivs as defined by IEEE P1363a/ISO 18033
///
/// This implementation is based on IEEE P1363/ISO 18033.
/// </summary>
public partial class Kdf2BytesGenerator : BaseKdfBytesGenerator {
	/// <summary>
	/// Construct a KDF2 bytes generator. Generates key material
	/// according to IEEE P1363 or ISO 18033 depending on the initialisation.
	/// </summary>
	/// <param name="digest">the digest to be used as the source of derived keys.</param>
	public Kdf2BytesGenerator(IDigest digest) : base(1, digest) {
	}
}
