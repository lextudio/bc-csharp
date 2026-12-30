namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Implementation of the AIMer digital signature scheme as specified in the AIMer documentation.
 * This class provides low-level cryptographic operations for both signature generation and verification,
 * including finite field arithmetic over GF(2^128), GF(2^192), and GF(2^256), matrix generation,
 * MPC-based proofs, and the AIM2 block cipher.
 *
 * <p>AIMer is a <b>selected algorithm</b> in the <b>Korean Post-Quantum Cryptography (KPQC) project</b>.
 *
 * <p>References:</p>
 * <ul>
 *   <li><a href="https://aimer-signature.org/">AIMer Official Website</a></li>
 *   <li><a href="https://aimer-signature.org/docs/AIMer_Specification_v260130.pdf">AIMer Specification Document</a></li>
 *   <li><a href="https://github.com/samsungsds-research-papers/AIMer">AIMer Reference Implementation (unavailable right now)</a></li>
 * </ul>
 *
 * <p>This engine supports three security levels (128, 192, and 256 bits), each with fast and small variants.
 * The field size is automatically selected based on the provided {@link AIMerParameters}.</p>
 */
public partial class AIMerSigner : IMessageSigner {
	private SecureRandom random;

	private AIMerParameters @params;

	private AIMerPublicKeyParameters pubKey;

	private AIMerPrivateKeyParameters privKey;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				privKey = (AIMerPrivateKeyParameters)withRandom.Parameters;
				random = withRandom.Random;
			}
			else {
				privKey = (AIMerPrivateKeyParameters)param;
				random = CryptoServicesRegistrar.GetSecureRandom();
			}
			@params = privKey.GetParameters();
		}
		else {
			pubKey = (AIMerPublicKeyParameters)param;
			@params = pubKey.GetParameters();
			privKey = null;
			random = null;
		}
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		byte[] sig = new byte[@params.GetSignatureBytes()];
		AIMerEngine engine = new AIMerEngine(@params);
		int result = engine.Crypto_sign_signature(sig, message, message.Length, privKey.GetEncoded(), @params, random);
		if (result != 0) {
			// returning an empty array here would be handed on as if it were a signature
			throw new System.InvalidOperationException("unable to generate AIMer signature");
		}
		return sig;
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		// An AIMer signature is exactly getSignatureBytes() long: a shorter buffer
		// would be indexed past its end, and accepting a longer one would make the
		// encoding non-unique - trailing bytes could be added to a valid signature
		// and it would still verify.
		if (signature.Length != @params.GetSignatureBytes()) {
			return false;
		}
		AIMerEngine engine = new AIMerEngine(@params);
		return engine.Crypto_sign_verify(signature, signature.Length, message, message.Length, pubKey.GetEncoded(), @params) == 0;
	}
}
