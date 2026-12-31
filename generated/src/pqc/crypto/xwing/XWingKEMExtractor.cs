namespace Org.BouncyCastle.Pqc.Crypto.Xwing;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;
using MLKemExtractor = Org.BouncyCastle.Crypto.Kems.MLKemExtractor;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;

/// <summary>Implements the decapsulation process of the X-Wing hybrid Key Encapsulation Mechanism (KEM).</summary>
/// <seealso href="https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/07/"/>
/// <remarks>
/// This class allows the recipient to derive the shared secret from a given ciphertext using their private key,
/// as defined in the X-Wing KEM specification.
/// </remarks>
public partial class XWingKemExtractor : IEncapsulatedSecretExtractor {
	private const int MLKEM_CIPHERTEXT_SIZE = 1088;

	private readonly XWingPrivateKeyParameters key;

	private readonly MLKemExtractor mlkemExtractor;

	public XWingKemExtractor(XWingPrivateKeyParameters privParams) {
		this.key = privParams;
		this.mlkemExtractor = new MLKemExtractor(key.GetKyberPrivateKey());
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		// 1. Split ciphertext into ML-KEM and X25519 parts
		byte[] ctM = Arrays.CopyOfRange(encapsulation, 0, MLKEM_CIPHERTEXT_SIZE);
		byte[] ctX = Arrays.CopyOfRange(encapsulation, MLKEM_CIPHERTEXT_SIZE, encapsulation.Length);
		// 2. Compute X25519 shared secret
		byte[] ssX = XWingKemGenerator.ComputeSSX(new X25519PublicKeyParameters(ctX, 0), key.GetXDHPrivateKey());
		// 3. Compute combiner: SHA3-256(ssM || ssX || ctX || pkX || XWING_LABEL)
		byte[] kemSecret = XWingKemGenerator.ComputeSharedSecret(key.GetXDHPublicKey().GetEncoded(), mlkemExtractor.ExtractSecret(ctM), ctX, ssX);
		// 4. Cleanup intermediate values
		Arrays.Clear(ssX);
		return kemSecret;
	}

	public virtual int EncapsulationLength {
		get {
			return mlkemExtractor.EncapsulationLength + X25519PublicKeyParameters.KeySize;
		}
	}
}
