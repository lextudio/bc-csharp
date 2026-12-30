namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IPgpAlgorithmParameters = Org.BouncyCastle.Bcpg.OpenPgp.IPgpAlgorithmParameters;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpPrivateKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPrivateKey;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;

public partial class BcPgpKeyPair : PgpKeyPair {
	private static PgpPublicKey GetPublicKey(int version, int algorithm, IPgpAlgorithmParameters parameters, AsymmetricKeyParameter pubKey, Date date) {
		return (new BcPgpKeyConverter()).GetPGPPublicKey(version, algorithm, parameters, pubKey, date);
	}

	private static PgpPrivateKey GetPrivateKey(PgpPublicKey pub, AsymmetricKeyParameter privKey) {
		return (new BcPgpKeyConverter()).GetPGPPrivateKey(pub, privKey);
	}

	public BcPgpKeyPair(int algorithm, AsymmetricCipherKeyPair keyPair, Date date) : this(PublicKeyPacket.Version4, algorithm, keyPair, date) {
	}

	public BcPgpKeyPair(int version, int algorithm, AsymmetricCipherKeyPair keyPair, Date date) {
		this.pub = GetPublicKey(version, algorithm, null, keyPair.Public, date);
		this.priv = GetPrivateKey(this.pub, keyPair.Private);
	}

	public BcPgpKeyPair(int algorithm, IPgpAlgorithmParameters parameters, AsymmetricCipherKeyPair keyPair, Date date) : this(PublicKeyPacket.Version4, algorithm, parameters, keyPair, date) {
	}

	public BcPgpKeyPair(int version, int algorithm, IPgpAlgorithmParameters parameters, AsymmetricCipherKeyPair keyPair, Date date) {
		this.pub = GetPublicKey(version, algorithm, parameters, keyPair.Public, date);
		this.priv = GetPrivateKey(this.pub, keyPair.Private);
	}
}
