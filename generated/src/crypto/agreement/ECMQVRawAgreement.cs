namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;
using MqvPrivateParameters = Org.BouncyCastle.Crypto.Parameters.MqvPrivateParameters;
using MqvPublicParameters = Org.BouncyCastle.Crypto.Parameters.MqvPublicParameters;

public sealed partial class ECMqvRawAgreement : IRawAgreement {
	private MqvPrivateParameters privateParams;

	public void Init(ICipherParameters parameters) {
		this.privateParams = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<MqvPrivateParameters>(parameters);
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECMQV", this.privateParams.StaticPrivateKey));
	}

	public int AgreementSize {
		get {
			return privateParams.StaticPrivateKey.Parameters.Curve.FieldElementEncodingLength;
		}
	}

	public void CalculateAgreement(ICipherParameters publicKey, byte[] buf, int off) {
		ECMqvBasicAgreement.CalculateAgreementFieldElement(privateParams, (MqvPublicParameters)publicKey).EncodeTo(buf, off);
	}
}
