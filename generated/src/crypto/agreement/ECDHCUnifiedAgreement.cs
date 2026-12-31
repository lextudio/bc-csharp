namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using EcdhuPrivateParameters = Org.BouncyCastle.Crypto.Parameters.EcdhuPrivateParameters;
using EcdhuPublicParameters = Org.BouncyCastle.Crypto.Parameters.EcdhuPublicParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>
/// EC Unified static/ephemeral agreement as described in NIST SP 800-56A using EC co-factor Diffie-Hellman.
/// </summary>
public partial class ECDHCUnifiedAgreement {
	private EcdhuPrivateParameters privParams;

	public virtual void Init(ICipherParameters key) {
		this.privParams = (EcdhuPrivateParameters)key;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECCDHU", this.privParams.GetStaticPrivateKey()));
	}

	public virtual int FieldSize {
		get {
			return privParams.GetStaticPrivateKey().Parameters.Curve.FieldElementEncodingLength;
		}
	}

	public virtual byte[] CalculateAgreement(ICipherParameters pubKey) {
		EcdhuPublicParameters pubParams = (EcdhuPublicParameters)pubKey;
		ECDhcRawAgreement ecDHC = new ECDhcRawAgreement();
		int fieldSize = FieldSize;
		byte[] result = new byte[fieldSize * 2];
		ecDHC.Init(privParams.GetStaticPrivateKey());
		ecDHC.CalculateAgreement(pubParams.GetStaticPublicKey(), result, fieldSize);
		ecDHC.Init(privParams.GetEphemeralPrivateKey());
		ecDHC.CalculateAgreement(pubParams.GetEphemeralPublicKey(), result, 0);
		return result;
	}
}
