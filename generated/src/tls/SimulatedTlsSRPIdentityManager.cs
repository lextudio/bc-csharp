namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Srp6Group = Org.BouncyCastle.Tls.Crypto.Srp6Group;
using Strings = Org.BouncyCastle.Utilities.Strings;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using ITlsMac = Org.BouncyCastle.Tls.Crypto.ITlsMac;
using ITlsSrp6VerifierGenerator = Org.BouncyCastle.Tls.Crypto.ITlsSrp6VerifierGenerator;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;

/// <summary>
/// An implementation of <see cref="ITlsSrpIdentityManager"/> that simulates the existence of "unknown" identities
/// to obscure the fact that there is no verifier for them.
/// </summary>
public partial class SimulatedTlsSrpIdentityManager : ITlsSrpIdentityManager {
	private static readonly byte[] PREFIX_PASSWORD = Strings.ToByteArray("password");

	private static readonly byte[] PREFIX_SALT = Strings.ToByteArray("salt");

	/// <summary>
	/// Create a <see cref="SimulatedTlsSrpIdentityManager"/> that implements the algorithm from RFC 5054 2.5.1.3
	/// </summary>
	/// <param name="group">the <see cref="Srp6Group"/> defining the group that SRP is operating in</param>
	/// <param name="seedKey">the secret "seed key" referred to in RFC 5054 2.5.1.3</param>
	/// <returns>an instance of <see cref="SimulatedTlsSrpIdentityManager"/></returns>
	public static SimulatedTlsSrpIdentityManager GetRfc5054Default(ITlsCrypto crypto, Srp6Group group, byte[] seedKey) {
		ITlsMac mac = crypto.CreateHmac(MacAlgorithm.hmac_sha1);
		mac.SetKey(seedKey, 0, seedKey.Length);
		TlsSrpConfig srpConfig = new TlsSrpConfig();
		srpConfig.ExplicitNG = new BigInteger[] { group.N, group.G };
		return new SimulatedTlsSrpIdentityManager(group, crypto.CreateSrp6VerifierGenerator(srpConfig), mac);
	}

	protected Srp6Group m_group;

	protected ITlsSrp6VerifierGenerator m_verifierGenerator;

	protected ITlsMac m_mac;

	public SimulatedTlsSrpIdentityManager(Srp6Group group, ITlsSrp6VerifierGenerator verifierGenerator, ITlsMac mac) {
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
		srpConfig.ExplicitNG = new BigInteger[] { m_group.N, m_group.G };
		return new TlsSrpLoginParameters(identity, srpConfig, verifier, salt);
	}
}
