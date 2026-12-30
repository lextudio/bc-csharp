namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;
using XdhuPrivateParameters = Org.BouncyCastle.Crypto.Parameters.XdhuPrivateParameters;
using XdhuPublicParameters = Org.BouncyCastle.Crypto.Parameters.XdhuPublicParameters;

public partial class XdhUnifiedAgreement : IRawAgreement {
	private readonly IRawAgreement xAgreement;

	private XdhuPrivateParameters privParams;

	public XdhUnifiedAgreement(IRawAgreement xAgreement) {
		this.xAgreement = xAgreement;
	}

	public virtual void Init(ICipherParameters key) {
		this.privParams = (XdhuPrivateParameters)key;
		xAgreement.Init(privParams.GetStaticPrivateKey());
		// constraint check
	}

	public virtual int AgreementSize {
		get {
			return xAgreement.AgreementSize * 2;
		}
	}

	public virtual void CalculateAgreement(ICipherParameters publicKey, byte[] buf, int off) {
		XdhuPublicParameters pubParams = (XdhuPublicParameters)publicKey;
		xAgreement.Init(privParams.GetEphemeralPrivateKey());
		xAgreement.CalculateAgreement(pubParams.GetEphemeralPublicKey(), buf, off);
		xAgreement.Init(privParams.GetStaticPrivateKey());
		xAgreement.CalculateAgreement(pubParams.GetStaticPublicKey(), buf, off + xAgreement.AgreementSize);
	}
}
