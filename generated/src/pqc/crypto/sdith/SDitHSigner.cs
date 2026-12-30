namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithContext = Org.BouncyCastle.Crypto.Parameters.ParametersWithContext;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * SDitH (Syndrome-Decoding-in-the-Head) signer for the Hypercube variant.
 * <p>
 * Implements {@link MessageSigner} (one-shot whole-message signing) — the
 * signature scheme hashes the message inside the protocol so there is no
 * benefit to a streaming {@code Signer} API. Returned signatures are the raw
 * SDitH signature bytes (the reference KAT generator appends the message
 * itself; that concatenation is left to the caller / a JCA wrapper).
 */
public partial class SDitHSigner : IMessageSigner {
	private SDitHParameters parameters;

	private SDitHPrivateKeyParameters privKey;

	private SDitHPublicKeyParameters pubKey;

	private SecureRandom random;

	public SDitHSigner() {
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		// The JCA SignatureSpi wraps the key parameters in ParametersWithContext via
		// BaseDeterministicOrRandomSignature.reInit; SDitH itself has no context-byte
		// support yet, so unwrap and ignore the context.
		if (param is ParametersWithContext) {
			param = ((ParametersWithContext)param).Parameters;
		}
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				privKey = (SDitHPrivateKeyParameters)withRandom.Parameters;
				random = withRandom.Random;
			}
			else {
				privKey = (SDitHPrivateKeyParameters)param;
				random = CryptoServicesRegistrar.GetSecureRandom();
			}
			parameters = privKey.GetParameters();
		}
		else {
			privKey = null;
			random = null;
			pubKey = (SDitHPublicKeyParameters)param;
			parameters = pubKey.GetParameters();
		}
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		if (privKey == null) {
			throw new System.InvalidOperationException("SDitHSigner not initialised for signing");
		}
		if (parameters.GetVariant() == SDitHParameters.VARIANT_THRESHOLD) {
			SDitHThresholdEngine engine = new SDitHThresholdEngine(parameters, random);
			SDitHEngine.SDitHPrivateKeyExpanded expanded = engine.ExpandPrivateKey(privKey.GetHASeed(), privKey.GetY(), privKey.GetSA(), privKey.GetQPoly(), privKey.GetPPoly());
			return engine.Sign(expanded, message, 0, message.Length);
		}
		SDitHEngine engine_1 = new SDitHEngine(parameters, random);
		SDitHEngine.SDitHPrivateKeyExpanded expanded_1 = engine_1.ExpandPrivateKey(privKey.GetHASeed(), privKey.GetY(), privKey.GetSA(), privKey.GetQPoly(), privKey.GetPPoly());
		return engine_1.Sign(expanded_1, message, 0, message.Length);
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		if (pubKey == null) {
			throw new System.InvalidOperationException("SDitHSigner not initialised for verification");
		}
		SecureRandom rng = random == null ? CryptoServicesRegistrar.GetSecureRandom() : random;
		if (parameters.GetVariant() == SDitHParameters.VARIANT_THRESHOLD) {
			SDitHThresholdEngine engine = new SDitHThresholdEngine(parameters, rng);
			SDitHEngine.SDitHPublicKeyExpanded expanded = engine.ExpandPublicKey(pubKey.GetHASeed(), pubKey.GetY());
			return engine.Verify(expanded, message, 0, message.Length, signature, 0, signature.Length);
		}
		SDitHEngine engine_1 = new SDitHEngine(parameters, rng);
		SDitHEngine.SDitHPublicKeyExpanded expanded_1 = engine_1.ExpandPublicKey(pubKey.GetHASeed(), pubKey.GetY());
		return engine_1.Verify(expanded_1, message, 0, message.Length, signature, 0, signature.Length);
	}
}
