namespace Org.BouncyCastle.Crypto.Signers;

using Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using HssPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.HssPrivateKeyParameters;
using HssPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.HssPublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using LmsContext = Org.BouncyCastle.Crypto.Signers.Lms.LmsContext;
using LmsParameters = Org.BouncyCastle.Crypto.Parameters.LmsParameters;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

public partial class HssSigner : ISigner {
	private readonly ByteArrayOutputStream buffer = new ByteArrayOutputStream();

	private HssPrivateKeyParameters privKey;

	private HssPublicKeyParameters pubKey;

	/*
	 * Initialise for signing or verification. A {@link ParametersWithRandom} wrapper is accepted
	 * and unwrapped, so a caller that supplies a random - as the operator builders do whenever
	 * setSecureRandom() has been called - is not refused; the random itself is not used. The
	 * message randomiser C is derived from the key's seed and the one-time index (RFC 8554
	 * sec. 4.2, following the reference implementation), so it is deterministic and cannot repeat
	 * while q does not.
	 *
	 * @param forSigning true for signing, false for verification.
	 * @param param the key, optionally wrapped in {@link ParametersWithRandom}.
	 */
	public virtual void Init(bool forSigning, ICipherParameters param) {
		// clear both first: a re-init only assigned the key for the mode being set, so a signer
		// initialised for verification kept the private key from an earlier signing init and would
		// still sign with it - and vice versa.
		this.privKey = null;
		this.pubKey = null;
		if (param is ParametersWithRandom) {
			param = ((ParametersWithRandom)param).Parameters;
		}
		int bitsOfSecurity;
		if (forSigning) {
			this.privKey = (HssPrivateKeyParameters)param;
			// the strength of the hierarchy is that of its weakest level
			LmsParameters[] lmsParams = privKey.GetLMSParameters();
			bitsOfSecurity = Integer.MAX_VALUE;
			for (int i = 0; i != lmsParams.Length; i++) {
				bitsOfSecurity = JavaMath.Min(bitsOfSecurity, lmsParams[i].GetLMSigParam().GetClassicalSecurityStrength());
			}
		}
		else {
			this.pubKey = (HssPublicKeyParameters)param;
			bitsOfSecurity = pubKey.GetLMSPublicKey().GetSigParameters().GetClassicalSecurityStrength();
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("HSS", bitsOfSecurity, param, forSigning));
		Reset();
	}

	/*
	 * Sign the passed in message. This is the one-shot form; it must not be mixed with the
	 * buffered form, so a call made with data already absorbed through {@link #update(byte)} is
	 * refused rather than silently discarding it - call {@link #reset()} first, or use
	 * {@link #generateSignature()} to sign what was buffered.
	 *
	 * @param message the message to be signed.
	 * @return the signature.
	 * @throws IllegalStateException if a buffered message is present, or the signer is not
	 * initialised for signing.
	 */
	public virtual byte[] GenerateSignature(byte[] message) {
		if (buffer.Size() != 0) {
			throw new System.InvalidOperationException("buffered message present: call reset() or use generateSignature()");
		}
		if (privKey == null) {
			throw new System.InvalidOperationException("HSSSigner not initialised for signature generation");
		}
		LmsContext context = privKey.GenerateLMSContext();
		context.BlockUpdate(message, 0, message.Length);
		return privKey.GenerateSignature(context);
	}

	/*
	 * Verify the passed in signature against the passed in message. This is the one-shot form; it
	 * must not be mixed with the buffered form, so a call made with data already absorbed through
	 * {@link #update(byte)} is refused rather than silently discarding it - call
	 * {@link #reset()} first, or use {@link #verifySignature(byte[])} to verify what was
	 * buffered.
	 *
	 * @param message the message the signature is claimed to be over.
	 * @param signature the candidate signature.
	 * @return true if the signature verifies, false otherwise.
	 * @throws IllegalStateException if a buffered message is present, or the signer is not
	 * initialised for verification.
	 */
	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		if (buffer.Size() != 0) {
			throw new System.InvalidOperationException("buffered message present: call reset() or use verifySignature(byte[])");
		}
		// checked before the catch-all below so a missing init is reported rather than
		// being folded into "signature did not verify"
		if (pubKey == null) {
			throw new System.InvalidOperationException("HSSSigner not initialised for verification");
		}
		// a malformed signature must not throw out of verify; scoped to the decode alone, since
		// past it the engine reports an inconsistent signature by returning false
		LmsContext context;
		try {
			context = pubKey.GenerateLMSContext(signature);
		}
		catch (System.Exception e) when (Sharpen.Throwables.IsRuntime(e)) {
			return false;
		}
		context.BlockUpdate(message, 0, message.Length);
		return pubKey.Verify(context);
	}

	/*
	 * Absorb a byte of the message to be signed or verified. The buffered message is consumed by
	 * {@link #generateSignature()} / {@link #verifySignature(byte[])}, which reset the buffer.
	 */
	public virtual void Update(byte b) {
		buffer.Write((sbyte)b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		buffer.Write(@in, off, len);
	}

	public virtual byte[] GenerateSignature() {
		byte[] message = buffer.ToByteArray();
		Reset();
		return GenerateSignature(message);
	}

	public virtual bool VerifySignature(byte[] signature) {
		byte[] message = buffer.ToByteArray();
		Reset();
		return VerifySignature(message, signature);
	}

	public virtual void Reset() {
		buffer.Reset();
	}
}
