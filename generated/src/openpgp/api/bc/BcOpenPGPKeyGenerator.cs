namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Bc;

using Org.BouncyCastle.Sharpen;
using OpenPgpKeyGenerator = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpKeyGenerator;

/*
 * Bouncy Castle implementation of {@link OpenPGPKeyGenerator}.
 */
public partial class BcOpenPgpKeyGenerator : OpenPgpKeyGenerator {
	/*
	 * Create a new key generator for OpenPGP v6 keys.
	 *
	 * @param version key version
	 */
	public BcOpenPgpKeyGenerator(int version) : this(version, new Date()) {
	}

	/*
	 * Create a new key generator for OpenPGP v6 keys.
	 * The key creation time will be set to {@code creationTime}
	 *
	 * @param version key version
	 * @param creationTime creation time of the generated OpenPGP key
	 */
	public BcOpenPgpKeyGenerator(int version, Date creationTime) : this(version, creationTime, true) {
	}

	/*
	 * Create a new OpenPGP key generator for v6 keys.
	 *
	 * @param version key version
	 * @param creationTime           creation time of the key and signatures
	 * @param aeadProtection whether the key shall be protected using AEAD. If false, the key is protected using CFB.
	 */
	public BcOpenPgpKeyGenerator(int version, Date creationTime, bool aeadProtection) : base(new BcOpenPgpImplementation(), version, aeadProtection, creationTime) {
	}
}
