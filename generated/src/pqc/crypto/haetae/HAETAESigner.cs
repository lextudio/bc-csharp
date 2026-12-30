namespace Org.BouncyCastle.Pqc.Crypto.Haetae;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithContext = Org.BouncyCastle.Crypto.Parameters.ParametersWithContext;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class HaetaeSigner : IMessageSigner {
	private static readonly byte[] EMPTY_CONTEXT = new byte[0];

	private byte[] pre;

	private SecureRandom random;

	private HaetaeParameters @params;

	private HaetaePublicKeyParameters pubKey;

	private HaetaePrivateKeyParameters privKey;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		pre = EMPTY_CONTEXT;
		if (param is ParametersWithContext) {
			ParametersWithContext withContext = (ParametersWithContext)param;
			pre = withContext.GetContext();
			param = withContext.Parameters;
			if (pre.Length > 256) {
				throw new System.ArgumentException("context too long");
			}
		}
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				privKey = (HaetaePrivateKeyParameters)withRandom.Parameters;
				random = withRandom.Random;
			}
			else {
				privKey = (HaetaePrivateKeyParameters)param;
				random = CryptoServicesRegistrar.GetSecureRandom();
			}
			@params = privKey.GetParameters();
		}
		else {
			pubKey = (HaetaePublicKeyParameters)param;
			@params = pubKey.GetParameters();
			privKey = null;
			random = null;
		}
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		byte[] rnd = new byte[32];
		byte[] sig = new byte[@params.GetCryptoBytes()];
		random.NextBytes(rnd);
		HaetaeEngine engine = new HaetaeEngine(@params);
		engine.CryptoSignSignatureInternal(sig, message, pre, rnd, privKey.GetEncoded());
		return sig;
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		HaetaeEngine engine = new HaetaeEngine(@params);
		return engine.CryptoSignVerifyInternal(signature, message, pre, pubKey.GetEncoded());
	}
}
