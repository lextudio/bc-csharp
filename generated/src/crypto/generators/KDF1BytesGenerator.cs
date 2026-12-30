namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

/*
 * KDF1 generator for derived keys and ivs as defined by IEEE P1363a/ISO 18033
 * <br>
 * This implementation is based on ISO 18033/IEEE P1363a.
 */
public partial class Kdf1BytesGenerator : BaseKdfBytesGenerator {
	/*
	 * Construct a KDF1 byte generator.
	 * <p>
	 * @param digest the digest to be used as the source of derived keys.
	 */
	public Kdf1BytesGenerator(IDigest digest) : base(0, digest) {
	}
}
