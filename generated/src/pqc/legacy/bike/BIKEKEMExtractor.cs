namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

public partial class BikeKemExtractor : IEncapsulatedSecretExtractor {
	private BikeEngine engine;

	private BikeKeyParameters key;

	public BikeKemExtractor(BikePrivateKeyParameters privParams) {
		this.key = privParams;
		InitCipher(key.Parameters);
	}

	private void InitCipher(BikeParameters param) {
		engine = param.GetEngine();
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		byte[] session_key = new byte[engine.SessionKeySize];
		BikePrivateKeyParameters secretKey = (BikePrivateKeyParameters)key;
		// Extract c0, c1 from encapsulation c
		byte[] c0 = Arrays.CopyOfRange(encapsulation, 0, secretKey.Parameters.RByte);
		byte[] c1 = Arrays.CopyOfRange(encapsulation, secretKey.Parameters.RByte, encapsulation.Length);
		byte[] h0 = secretKey.GetH0();
		byte[] h1 = secretKey.GetH1();
		byte[] sigma = secretKey.GetSigma();
		engine.Decaps(session_key, h0, h1, sigma, c0, c1);
		return Arrays.CopyOfRange(session_key, 0, key.Parameters.GetSessionKeySize() / 8);
	}

	public virtual int EncapsulationLength {
		get {
			return key.Parameters.RByte + key.Parameters.LByte;
		}
	}
}
