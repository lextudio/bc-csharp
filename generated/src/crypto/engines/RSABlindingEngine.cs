namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using RsaBlindingParameters = Org.BouncyCastle.Crypto.Parameters.RsaBlindingParameters;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;

/// <summary>
/// This does your basic RSA Chaum's blinding and unblinding as outlined in
/// "Handbook of Applied Cryptography", page 475. You need to use this if you are
/// trying to get another party to generate signatures without them being aware
/// of the message they are signing.
/// </summary>
public partial class RsaBlindingEngine : IAsymmetricBlockCipher {
	private RsaCoreEngine core = new RsaCoreEngine();

	private RsaKeyParameters key;

	private BigInteger blindingFactor;

	private bool forEncryption;

	/// <summary>Initialise the blinding engine.</summary>
	/// <param name="forEncryption">true if we are encrypting (blinding), false otherwise.</param>
	/// <param name="param">the necessary RSA key parameters.</param>
	public virtual void Init(bool forEncryption, ICipherParameters param) {
		RsaBlindingParameters p;
		if (param is ParametersWithRandom) {
			ParametersWithRandom rParam = (ParametersWithRandom)param;
			p = (RsaBlindingParameters)rParam.Parameters;
		}
		else {
			p = (RsaBlindingParameters)param;
		}
		core.Init(forEncryption, p.PublicKey);
		this.forEncryption = forEncryption;
		this.key = p.PublicKey;
		this.blindingFactor = p.BlindingFactor;
	}

	/// <summary>
	/// Return the maximum size for an input block to this engine.
	/// For RSA this is always one byte less than the key size on
	/// encryption, and the same length as the key size on decryption.
	/// </summary>
	/// <value>maximum size for an input block.</value>
	public virtual int InputBlockSize {
		get {
			return core.InputBlockSize;
		}
	}

	/// <summary>
	/// Return the maximum size for an output block to this engine.
	/// For RSA this is always one byte less than the key size on
	/// decryption, and the same length as the key size on encryption.
	/// </summary>
	/// <value>maximum size for an output block.</value>
	public virtual int OutputBlockSize {
		get {
			return core.OutputBlockSize;
		}
	}

	/// <summary>Process a single block using the RSA blinding algorithm.</summary>
	/// <param name="in">the input array.</param>
	/// <param name="inOff">the offset into the input buffer where the data starts.</param>
	/// <param name="inLen">the length of the data to be processed.</param>
	/// <returns>the result of the RSA process.</returns>
	/// <exception cref="DataLengthException">the input block is too large.</exception>
	public virtual byte[] ProcessBlock(byte[] @in, int inOff, int inLen) {
		BigInteger msg = core.ConvertInput(@in, inOff, inLen);
		if (forEncryption) {
			msg = BlindMessage(msg);
		}
		else {
			msg = UnblindMessage(msg);
		}
		return core.ConvertOutput(msg);
	}

	/*
	 * Blind message with the blind factor.
	 */
	private BigInteger BlindMessage(BigInteger msg) {
		BigInteger blindMsg = blindingFactor;
		blindMsg = msg.Multiply(blindMsg.ModPow(key.Exponent, key.Modulus));
		blindMsg = blindMsg.Mod(key.Modulus);
		return blindMsg;
	}

	/*
	 * Unblind the message blinded with the blind factor.
	 */
	private BigInteger UnblindMessage(BigInteger blindedMsg) {
		BigInteger m = key.Modulus;
		BigInteger msg = blindedMsg;
		BigInteger blindFactorInverse = BigIntegers.ModOddInverse(m, blindingFactor);
		msg = msg.Multiply(blindFactorInverse);
		msg = msg.Mod(m);
		return msg;
	}
}
