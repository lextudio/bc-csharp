namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

public partial class FalconSigner : IMessageSigner {
	private byte[] encodedkey;

	private FalconNist nist;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		FalconParameters falconParams;
		ICipherParameters key;
		if (forSigning) {
			if (param is ParametersWithRandom) {
				FalconPrivateKeyParameters skparam = ((FalconPrivateKeyParameters)((ParametersWithRandom)param).Parameters);
				encodedkey = skparam.GetEncoded();
				nist = new FalconNist(skparam.Parameters.LogN, skparam.Parameters.NonceLength, ((ParametersWithRandom)param).Random);
				falconParams = skparam.Parameters;
				key = skparam;
			}
			else {
				FalconPrivateKeyParameters skparam = (FalconPrivateKeyParameters)param;
				encodedkey = ((FalconPrivateKeyParameters)param).GetEncoded();
				nist = new FalconNist(skparam.Parameters.LogN, skparam.Parameters.NonceLength, CryptoServicesRegistrar.GetSecureRandom());
				falconParams = skparam.Parameters;
				key = skparam;
			}
		}
		else {
			FalconPublicKeyParameters pkparam = (FalconPublicKeyParameters)param;
			encodedkey = pkparam.GetH();
			nist = new FalconNist(pkparam.Parameters.LogN, pkparam.Parameters.NonceLength, CryptoServicesRegistrar.GetSecureRandom());
			falconParams = pkparam.Parameters;
			key = pkparam;
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("Falcon", falconParams.GetClassicalSecurityStrength(), key, forSigning ? CryptoServicePurpose.SIGNING : CryptoServicePurpose.VERIFYING));
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		byte[] sm = new byte[nist.CRYPTO_BYTES];
		return nist.CryptoSign(sm, message, message.Length, encodedkey);
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		// Reject a malformed/truncated signature before indexing it: a signature
		// shorter than the header byte + nonce would otherwise throw
		// ArrayIndexOutOfBoundsException / NegativeArraySizeException here.
		if (signature.Length < nist.NONCELEN + 1) {
			return false;
		}
		if (signature[0] != (byte)(0x30 + nist.LOGN)) {
			return false;
		}
		byte[] nonce = new byte[nist.NONCELEN];
		byte[] sig = new byte[signature.Length - nist.NONCELEN - 1];
		JavaSystem.Arraycopy(signature, 1, nonce, 0, nist.NONCELEN);
		JavaSystem.Arraycopy(signature, nist.NONCELEN + 1, sig, 0, signature.Length - nist.NONCELEN - 1);
		return nist.CryptoSignOpen(sig, nonce, message, encodedkey) == 0;
	}
}
