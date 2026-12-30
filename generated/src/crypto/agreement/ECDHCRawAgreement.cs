namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;

public sealed partial class ECDhcRawAgreement : IRawAgreement {
	private ECPrivateKeyParameters privateKey;

	public void Init(ICipherParameters parameters) {
		this.privateKey = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<ECPrivateKeyParameters>(parameters);
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECCDH", this.privateKey));
	}

	public int AgreementSize {
		get {
			return privateKey.Parameters.Curve.FieldElementEncodingLength;
		}
	}

	public void CalculateAgreement(ICipherParameters publicKey, byte[] buf, int off) {
		ECDHCBasicAgreement.CalculateAgreementFieldElement(privateKey, (ECPublicKeyParameters)publicKey).EncodeTo(buf, off);
	}
}
