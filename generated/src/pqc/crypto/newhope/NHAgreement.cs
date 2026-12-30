namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class NHAgreement {
	private NHPrivateKeyParameters privKey;

	public virtual void Init(ICipherParameters param) {
		privKey = (NHPrivateKeyParameters)param;
	}

	public virtual byte[] CalculateAgreement(ICipherParameters otherPublicKey) {
		NHPublicKeyParameters pubKey = (NHPublicKeyParameters)otherPublicKey;
		byte[] sharedValue = new byte[NewHope.AGREEMENT_SIZE];
		NewHope.SharedA(sharedValue, privKey.secData, pubKey.pubData);
		return sharedValue;
	}
}
