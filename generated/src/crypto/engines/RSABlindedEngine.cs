namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaPrivateCrtKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * this does your basic RSA algorithm with blinding
 */
public partial class RsaBlindedEngine : IAsymmetricBlockCipher {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private RsaCoreEngine core = new RsaCoreEngine();

	private RsaKeyParameters key;

	private SecureRandom random;

	/*
	 * initialise the RSA engine.
	 *
	 * @param forEncryption true if we are encrypting, false otherwise.
	 * @param parameters the necessary RSA key parameters.
	 */
	public virtual void Init(bool forEncryption, ICipherParameters parameters) {
		SecureRandom providedRandom = null;
		if (parameters is ParametersWithRandom) {
			ParametersWithRandom withRandom = (ParametersWithRandom)parameters;
			providedRandom = withRandom.Random;
			parameters = withRandom.Parameters;
		}
		SecureRandom initRandom = InitSecureRandom(parameters is RsaPrivateCrtKeyParameters, providedRandom);
		// pass the random on so the core's exponent blinding uses the same source
		core.Init(forEncryption, initRandom == null ? parameters : new ParametersWithRandom(parameters, initRandom));
		this.key = (RsaKeyParameters)parameters;
		this.random = initRandom;
	}

	/*
	 * Return the maximum size for an input block to this engine.
	 * For RSA this is always one byte less than the key size on
	 * encryption, and the same length as the key size on decryption.
	 *
	 * @return maximum size for an input block.
	 */
	public virtual int GetInputBlockSize() {
		return core.GetInputBlockSize();
	}

	/*
	 * Return the maximum size for an output block to this engine.
	 * For RSA this is always one byte less than the key size on
	 * decryption, and the same length as the key size on encryption.
	 *
	 * @return maximum size for an output block.
	 */
	public virtual int GetOutputBlockSize() {
		return core.GetOutputBlockSize();
	}

	/*
	 * Process a single block using the basic RSA algorithm.
	 *
	 * @param in the input array.
	 * @param inOff the offset into the input buffer where the data starts.
	 * @param inLen the length of the data to be processed.
	 * @return the result of the RSA process.
	 * @throws DataLengthException the input block is too large.
	 */
	public virtual byte[] ProcessBlock(byte[] @in, int inOff, int inLen) {
		if (key == null) {
			throw new System.InvalidOperationException("RSA engine not initialised");
		}
		BigInteger input = core.ConvertInput(@in, inOff, inLen);
		BigInteger result = ProcessInput(input);
		return core.ConvertOutput(result);
	}

	protected virtual SecureRandom InitSecureRandom(bool needed, SecureRandom provided) {
		return needed ? CryptoServicesRegistrar.GetSecureRandom(provided) : null;
	}

	private BigInteger ProcessInput(BigInteger input) {
		if (key is RsaPrivateCrtKeyParameters) {
			RsaPrivateCrtKeyParameters crtKey = (RsaPrivateCrtKeyParameters)key;
			BigInteger e = crtKey.PublicExponent;
			if (e != null) {
				BigInteger m = crtKey.Modulus;
				BigInteger r = BigIntegers.CreateRandomInRange(ONE, m.Subtract(ONE), random);
				BigInteger blind = r.ModPow(e, m);
				BigInteger unblind = BigIntegers.ModOddInverse(m, r);
				BigInteger blindedInput = blind.Multiply(input).Mod(m);
				BigInteger blindedResult = core.ProcessBlock(blindedInput);
				return unblind.Multiply(blindedResult).Mod(m);
			}
		}
		return core.ProcessBlock(input);
	}
}
