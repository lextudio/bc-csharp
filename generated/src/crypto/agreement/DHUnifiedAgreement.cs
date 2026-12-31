namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DhuPrivateParameters = Org.BouncyCastle.Crypto.Parameters.DhuPrivateParameters;
using DhuPublicParameters = Org.BouncyCastle.Crypto.Parameters.DhuPublicParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>FFC Unified static/ephemeral agreement as described in NIST SP 800-56A.</summary>
public partial class DHUnifiedAgreement {
	private DhuPrivateParameters privParams;

	public virtual void Init(ICipherParameters key) {
		this.privParams = (DhuPrivateParameters)key;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("DHU", this.privParams.GetStaticPrivateKey()));
	}

	public virtual int FieldSize {
		get {
			return (privParams.GetStaticPrivateKey().Parameters.P.BitLength() + 7) / 8;
		}
	}

	public virtual byte[] CalculateAgreement(ICipherParameters pubKey) {
		DhuPublicParameters pubParams = (DhuPublicParameters)pubKey;
		DHBasicAgreement sAgree = new DHBasicAgreement();
		DHBasicAgreement eAgree = new DHBasicAgreement();
		sAgree.Init(privParams.GetStaticPrivateKey());
		BigInteger sComp = sAgree.CalculateAgreement(pubParams.GetStaticPublicKey());
		eAgree.Init(privParams.GetEphemeralPrivateKey());
		BigInteger eComp = eAgree.CalculateAgreement(pubParams.GetEphemeralPublicKey());
		int fieldSize = FieldSize;
		byte[] result = new byte[fieldSize * 2];
		BigIntegers.AsUnsignedByteArray(eComp, result, 0, fieldSize);
		BigIntegers.AsUnsignedByteArray(sComp, result, fieldSize, fieldSize);
		return result;
	}
}
