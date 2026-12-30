namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class PicnicSigner : IMessageSigner {
	private PicnicPrivateKeyParameters privKey;

	private PicnicPublicKeyParameters pubKey;

	public PicnicSigner() {
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			privKey = (PicnicPrivateKeyParameters)param;
		}
		else {
			pubKey = (PicnicPublicKeyParameters)param;
		}
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		PicnicEngine engine = privKey.Parameters.GetEngine();
		byte[] sig = new byte[engine.GetSignatureSize(message.Length)];
		engine.crypto_sign(sig, message, privKey.GetEncoded());
		byte[] signature = new byte[engine.GetTrueSignatureSize()];
		JavaSystem.Arraycopy(sig, message.Length + 4, signature, 0, engine.GetTrueSignatureSize());
		return signature;
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		PicnicEngine engine = pubKey.Parameters.GetEngine();
		byte[] verify_message = new byte[message.Length];
		byte[] attached_signature = Arrays.Concatenate(Pack.IntToLittleEndian(signature.Length), message, signature);
		bool verify = engine.crypto_sign_open(verify_message, attached_signature, pubKey.GetEncoded());
		if (!Arrays.AreEqual(message, verify_message)) {
			return false;
		}
		return verify;
	}
}
