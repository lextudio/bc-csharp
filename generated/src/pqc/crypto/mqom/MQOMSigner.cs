namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * MQOM v2.1 lightweight signer. Implements the BCPQC one-shot
 * {@link MessageSigner} contract: {@link #generateSignature(byte[])} takes the
 * whole message and {@link #verifySignature(byte[], byte[])} takes the message
 * plus the candidate signature. Messages are hashed internally per the spec
 * (Hash2 in algorithm 3).
 *
 * <p>Per-call randomness (mseed, salt) is drawn from the {@code SecureRandom}
 * supplied via {@link ParametersWithRandom}; pass an explicit
 * {@code ParametersWithRandom} to make signing deterministic or to inject a
 * KAT-style fixed RNG.
 */
public partial class MqomSigner : IMessageSigner {
	private MqomPublicKeyParameters pubKey;

	private MqomPrivateKeyParameters privKey;

	private SecureRandom random;

	private MqomEngine engine;

	public MqomSigner() {
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				privKey = (MqomPrivateKeyParameters)withRandom.Parameters;
				random = withRandom.Random;
			}
			else {
				privKey = (MqomPrivateKeyParameters)param;
				random = CryptoServicesRegistrar.GetSecureRandom();
			}
			engine = MqomEngine.GetInstance(privKey.GetParameters());
		}
		else {
			pubKey = (MqomPublicKeyParameters)param;
			privKey = null;
			random = null;
			engine = MqomEngine.GetInstance(pubKey.GetParameters());
		}
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		if (privKey == null) {
			throw new System.InvalidOperationException("MQOMSigner not initialised for signing");
		}
		MqomParameters @params = privKey.GetParameters();
		byte[] mseed = new byte[@params.GetSeedSize()];
		byte[] salt = new byte[@params.GetSaltSize()];
		random.NextBytes(mseed);
		random.NextBytes(salt);
		return engine.Sign(privKey.GetEncoded(), message, salt, mseed);
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		if (pubKey == null) {
			throw new System.InvalidOperationException("MQOMSigner not initialised for verification");
		}
		return engine.Verify(pubKey.GetEncoded(), message, signature);
	}
}
