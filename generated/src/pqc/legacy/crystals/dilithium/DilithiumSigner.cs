namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class DilithiumSigner : IMessageSigner {
	private DilithiumPrivateKeyParameters privKey;

	private DilithiumPublicKeyParameters pubKey;

	private SecureRandom random;

	public DilithiumSigner() {
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			if (param is ParametersWithRandom) {
				privKey = (DilithiumPrivateKeyParameters)((ParametersWithRandom)param).Parameters;
				random = ((ParametersWithRandom)param).Random;
			}
			else {
				privKey = (DilithiumPrivateKeyParameters)param;
				random = null;
			}
		}
		else {
			pubKey = (DilithiumPublicKeyParameters)param;
		}
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		DilithiumEngine engine = privKey.Parameters.GetEngine(random);
		return engine.Sign(message, message.Length, privKey.rho, privKey.k, privKey.tr, privKey.t0, privKey.s1, privKey.s2);
	}

	public virtual byte[] InternalGenerateSignature(byte[] message, byte[] random) {
		DilithiumEngine engine = privKey.Parameters.GetEngine(this.random);
		return engine.SignSignatureInternal(message, message.Length, privKey.rho, privKey.k, privKey.tr, privKey.t0, privKey.s1, privKey.s2, random);
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		DilithiumEngine engine = pubKey.Parameters.GetEngine(random);
		return engine.SignOpen(message, signature, signature.Length, pubKey.rho, pubKey.t1);
	}
}
