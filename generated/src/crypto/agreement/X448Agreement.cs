namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;
using X448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PrivateKeyParameters;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;

public sealed partial class X448Agreement : IRawAgreement {
	private X448PrivateKeyParameters privateKey;

	public void Init(ICipherParameters parameters) {
		this.privateKey = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<X448PrivateKeyParameters>(parameters);
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("X448", this.privateKey));
	}

	public int AgreementSize {
		get {
			return X448PrivateKeyParameters.SecretSize;
		}
	}

	public void CalculateAgreement(ICipherParameters publicKey, byte[] buf, int off) {
		privateKey.GenerateSecret((X448PublicKeyParameters)publicKey, buf, off);
	}
}
