namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Bc;

using Org.BouncyCastle.Sharpen;
using IOpenPgpPolicy = Org.BouncyCastle.Bcpg.OpenPgp.Api.IOpenPgpPolicy;
using OpenPgpApi = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpApi;
using OpenPgpImplementation = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpImplementation;
using OpenPgpKeyGenerator = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpKeyGenerator;

/// <summary>
/// Implementation of <see cref="OpenPgpApi"/> using Bouncy Castles implementation of OpenPGP classes.
/// </summary>
public partial class BcOpenPgpApi : OpenPgpApi {
	public BcOpenPgpApi() : this(new BcOpenPgpImplementation()) {
	}

	public BcOpenPgpApi(OpenPgpImplementation implementation) : base(implementation) {
	}

	public BcOpenPgpApi(IOpenPgpPolicy policy) : this(new BcOpenPgpImplementation(), policy) {
	}

	public BcOpenPgpApi(OpenPgpImplementation implementation, IOpenPgpPolicy policy) : base(implementation, policy) {
	}

	public override OpenPgpKeyGenerator GenerateKey(int version) {
		return new BcOpenPgpKeyGenerator(version);
	}

	public override OpenPgpKeyGenerator GenerateKey(int version, Date creationTime) {
		return new BcOpenPgpKeyGenerator(version, creationTime);
	}

	public override OpenPgpKeyGenerator GenerateKey(int version, Date creationTime, bool aeadProtection) {
		return new BcOpenPgpKeyGenerator(version, creationTime, aeadProtection);
	}
}
