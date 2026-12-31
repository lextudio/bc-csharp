namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Bc;

using Org.BouncyCastle.Sharpen;
using OpenPgpKeyGenerator = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpKeyGenerator;

/// <summary>Bouncy Castle implementation of <see cref="OpenPgpKeyGenerator"/>.</summary>
public partial class BcOpenPgpKeyGenerator : OpenPgpKeyGenerator {
	/// <summary>Create a new key generator for OpenPGP v6 keys.</summary>
	/// <param name="version">key version</param>
	public BcOpenPgpKeyGenerator(int version) : this(version, new Date()) {
	}

	/// <summary>
	/// Create a new key generator for OpenPGP v6 keys.
	/// The key creation time will be set to <c>creationTime</c>
	/// </summary>
	/// <param name="version">key version</param>
	/// <param name="creationTime">creation time of the generated OpenPGP key</param>
	public BcOpenPgpKeyGenerator(int version, Date creationTime) : this(version, creationTime, true) {
	}

	/// <summary>Create a new OpenPGP key generator for v6 keys.</summary>
	/// <param name="version">key version</param>
	/// <param name="creationTime">creation time of the key and signatures</param>
	/// <param name="aeadProtection">whether the key shall be protected using AEAD. If false, the key is protected using CFB.</param>
	public BcOpenPgpKeyGenerator(int version, Date creationTime, bool aeadProtection) : base(new BcOpenPgpImplementation(), version, aeadProtection, creationTime) {
	}
}
