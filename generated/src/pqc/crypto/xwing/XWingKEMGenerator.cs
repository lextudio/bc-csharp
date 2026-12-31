namespace Org.BouncyCastle.Pqc.Crypto.Xwing;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using MLKemGenerator = Org.BouncyCastle.Crypto.Kems.MLKemGenerator;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;
using Strings = Org.BouncyCastle.Utilities.Strings;
using X25519Agreement = Org.BouncyCastle.Crypto.Agreement.X25519Agreement;
using X25519KeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.X25519KeyGenerationParameters;
using X25519KeyPairGenerator = Org.BouncyCastle.Crypto.Generators.X25519KeyPairGenerator;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;

/// <summary>Implements the encapsulation process of the X-Wing hybrid Key Encapsulation Mechanism (KEM).</summary>
/// <seealso href="https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/07/"/>
/// <remarks>
/// <para>
/// X-Wing is a general-purpose hybrid post-quantum/traditional KEM that combines X25519 and ML-KEM-768,
/// as specified in the IETF draft: draft-connolly-cfrg-xwing-kem-07.
/// </para>
/// <para>
/// This class facilitates the generation of ciphertexts and shared secrets using a recipient's public key.
/// </para>
/// </remarks>
public partial class XWingKemGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom random;

	private static readonly byte[] XWING_LABEL = Strings.ToByteArray("\\.//^\\");

	public XWingKemGenerator(SecureRandom random) {
		this.random = random;
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		XWingPublicKeyParameters key = (XWingPublicKeyParameters)recipientKey;
		MLKemPublicKeyParameters kyberPub = key.GetKyberPublicKey();
		X25519PublicKeyParameters xdhPub = key.GetXDHPublicKey();
		byte[] xdhPubBytes = xdhPub.GetEncoded();
		// 1. Perform ML-KEM encapsulation
		MLKemGenerator mlkemGen = new MLKemGenerator(random);
		ISecretWithEncapsulation mlkemSec = mlkemGen.GenerateEncapsulated(kyberPub);
		byte[] ctM = mlkemSec.Encapsulation;
		// 2. Generate ephemeral X25519 key pair
		X25519KeyPairGenerator xdhGen = new X25519KeyPairGenerator();
		xdhGen.Init(new X25519KeyGenerationParameters(random));
		AsymmetricCipherKeyPair ephXdhKp = xdhGen.GenerateKeyPair();
		byte[] ctX = ((X25519PublicKeyParameters)ephXdhKp.Public).GetEncoded();
		// 3. Perform X25519 agreement
		byte[] ssX = ComputeSSX(xdhPub, (X25519PrivateKeyParameters)ephXdhKp.Private);
		// 4. Compute shared secret: SHA3-256(ssM || ssX || ctX || pkX || label)
		byte[] ss = ComputeSharedSecret(xdhPubBytes, mlkemSec.Secret, ctX, ssX);
		// 5. Cleanup intermediate values
		Arrays.Clear(ssX);
		// 6. Return shared secret and encapsulation (ctM || ctX)
		return new SecretWithEncapsulationImpl(ss, Arrays.Concatenate(ctM, ctX));
	}

	internal static byte[] ComputeSSX(X25519PublicKeyParameters xdhPub, X25519PrivateKeyParameters ephXdhPriv) {
		X25519Agreement xdhAgreement = new X25519Agreement();
		xdhAgreement.Init(ephXdhPriv);
		byte[] ssX = new byte[xdhAgreement.AgreementSize];
		xdhAgreement.CalculateAgreement(xdhPub, ssX, 0);
		return ssX;
	}

	internal static byte[] ComputeSharedSecret(byte[] xdhPubBytes, byte[] ssM, byte[] ctX, byte[] ssX) {
		Sha3Digest sha3 = new Sha3Digest(256);
		sha3.BlockUpdate(ssM, 0, ssM.Length);
		sha3.BlockUpdate(ssX, 0, ssX.Length);
		sha3.BlockUpdate(ctX, 0, ctX.Length);
		sha3.BlockUpdate(xdhPubBytes, 0, xdhPubBytes.Length);
		sha3.BlockUpdate(XWING_LABEL, 0, XWING_LABEL.Length);
		byte[] ss = new byte[32];
		sha3.DoFinal(ss, 0);
		return ss;
	}
}
