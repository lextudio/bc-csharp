namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Unbalanced Oil and Vinegar (UOV) signer, classic variant. One-shot
/// MessageSigner: the message is absorbed in full inside generateSignature /
/// verifySignature, matching the reference pqov implementation.
/// </summary>
public partial class UovSigner : IMessageSigner {
	private UovPrivateKeyParameters privKey;

	private UovPublicKeyParameters pubKey;

	private SecureRandom random;

	private UovEngine engine;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				privKey = (UovPrivateKeyParameters)withRandom.Parameters;
				random = withRandom.Random;
			}
			else {
				privKey = (UovPrivateKeyParameters)param;
				random = CryptoServicesRegistrar.SecureRandom;
			}
			engine = new UovEngine(privKey.GetParameters());
		}
		else {
			privKey = null;
			random = null;
			pubKey = (UovPublicKeyParameters)param;
			engine = new UovEngine(pubKey.GetParameters());
		}
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		if (privKey == null) {
			throw new System.InvalidOperationException("UOVSigner not initialised for signing");
		}
		// Use the params-typed overload so the engine borrows the internal
		// byte[] read-only instead of cloning a multi-MB defensive copy
		// through privKey.getEncoded().
		return engine.Sign(privKey, message, random);
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		if (pubKey == null) {
			throw new System.InvalidOperationException("UOVSigner not initialised for verification");
		}
		return engine.Verify(pubKey, message, signature);
	}
}
