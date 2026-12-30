namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;

public sealed partial class X25519Agreement : IRawAgreement {
	private X25519PrivateKeyParameters privateKey;

	public void Init(ICipherParameters parameters) {
		this.privateKey = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<X25519PrivateKeyParameters>(parameters);
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("X25519", this.privateKey));
	}

	public int AgreementSize {
		get {
			return X25519PrivateKeyParameters.SecretSize;
		}
	}

	public void CalculateAgreement(ICipherParameters publicKey, byte[] buf, int off) {
		privateKey.GenerateSecret((X25519PublicKeyParameters)publicKey, buf, off);
	}
}
