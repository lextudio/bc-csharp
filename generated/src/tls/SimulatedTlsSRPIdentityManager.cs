namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Srp6Group = Org.BouncyCastle.Tls.Crypto.Srp6Group;
using Strings = Org.BouncyCastle.Utilities.Strings;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;
using TlsMac = Org.BouncyCastle.Tls.Crypto.TlsMac;
using TlsSrp6VerifierGenerator = Org.BouncyCastle.Tls.Crypto.TlsSrp6VerifierGenerator;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;

/*
 * An implementation of {@link TlsSRPIdentityManager} that simulates the existence of "unknown" identities
 * to obscure the fact that there is no verifier for them.
 */
public partial class SimulatedTlsSrpIdentityManager : TlsSrpIdentityManager {
	private static readonly byte[] PREFIX_PASSWORD = Strings.ToByteArray("password");

	private static readonly byte[] PREFIX_SALT = Strings.ToByteArray("salt");

	/*
	 * Create a {@link SimulatedTlsSRPIdentityManager} that implements the algorithm from RFC 5054 2.5.1.3
	 *
	 * @param group the {@link SRP6Group} defining the group that SRP is operating in
	 * @param seedKey the secret "seed key" referred to in RFC 5054 2.5.1.3
	 * @return an instance of {@link SimulatedTlsSRPIdentityManager}
	 */
	public static SimulatedTlsSrpIdentityManager GetRfc5054Default(TlsCrypto crypto, Srp6Group group, byte[] seedKey) {
		TlsMac mac = crypto.CreateHmac(MacAlgorithm.hmac_sha1);
		mac.SetKey(seedKey, 0, seedKey.Length);
		TlsSrpConfig srpConfig = new TlsSrpConfig();
		srpConfig.SetExplicitNG(new BigInteger[] { group.N, group.G });
		return new SimulatedTlsSrpIdentityManager(group, crypto.CreateSrp6VerifierGenerator(srpConfig), mac);
	}

	protected Srp6Group m_group;

	protected TlsSrp6VerifierGenerator m_verifierGenerator;

	protected TlsMac m_mac;

	public SimulatedTlsSrpIdentityManager(Srp6Group group, TlsSrp6VerifierGenerator verifierGenerator, TlsMac mac) {
		this.m_group = group;
		this.m_verifierGenerator = verifierGenerator;
		this.m_mac = mac;
	}

	public virtual TlsSrpLoginParameters GetLoginParameters(byte[] identity) {
		m_mac.Update(PREFIX_SALT, 0, PREFIX_SALT.Length);
		m_mac.Update(identity, 0, identity.Length);
		byte[] salt = m_mac.CalculateMac();
		m_mac.Update(PREFIX_PASSWORD, 0, PREFIX_PASSWORD.Length);
		m_mac.Update(identity, 0, identity.Length);
		byte[] password = m_mac.CalculateMac();
		BigInteger verifier = m_verifierGenerator.GenerateVerifier(salt, identity, password);
		TlsSrpConfig srpConfig = new TlsSrpConfig();
		srpConfig.SetExplicitNG(new BigInteger[] { m_group.N, m_group.G });
		return new TlsSrpLoginParameters(identity, srpConfig, verifier, salt);
	}
}
