namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using Utils = Org.BouncyCastle.Crypto.Signers.Utils;

public partial class HssSigner : ISigner {
	private readonly ByteArrayOutputStream buffer = new ByteArrayOutputStream();

	private HssPrivateKeyParameters privKey;

	private HssPublicKeyParameters pubKey;

	/// <summary>
	/// Initialise for signing or verification. A <see cref="ParametersWithRandom"/> wrapper is accepted
	/// and unwrapped, so a caller that supplies a random - as the operator builders do whenever
	/// setSecureRandom() has been called - is not refused; the random itself is not used. The
	/// message randomiser C is derived from the key's seed and the one-time index (RFC 8554
	/// sec. 4.2, following the reference implementation), so it is deterministic and cannot repeat
	/// while q does not.
	/// </summary>
	/// <param name="forSigning">true for signing, false for verification.</param>
	/// <param name="param">the key, optionally wrapped in <see cref="ParametersWithRandom"/>.</param>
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
			LmsParameters[] lmsParams = privKey.LmsParameters;
			bitsOfSecurity = Integer.MAX_VALUE;
			for (int i = 0; i != lmsParams.Length; i++) {
				bitsOfSecurity = JavaMath.Min(bitsOfSecurity, lmsParams[i].LMSigParam.ClassicalSecurityStrength);
			}
		}
		else {
			this.pubKey = (HssPublicKeyParameters)param;
			bitsOfSecurity = pubKey.LmsPublicKey.SigParameters.ClassicalSecurityStrength;
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("HSS", bitsOfSecurity, param, forSigning));
		Reset();
	}

	/// <summary>
	/// Sign the passed in message. This is the one-shot form; it must not be mixed with the
	/// buffered form, so a call made with data already absorbed through <see cref="HssSigner.Update"/> is
	/// refused rather than silently discarding it - call <see cref="HssSigner.Reset"/> first, or use
	/// <see cref="HssSigner.GenerateSignature"/> to sign what was buffered.
	/// </summary>
	/// <param name="message">the message to be signed.</param>
	/// <returns>the signature.</returns>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if a buffered message is present, or the signer is not
	/// initialised for signing.
	/// </remarks>
	public virtual byte[] GenerateSignature(byte[] message) {
		if (buffer.Size() != 0) {
			throw new System.InvalidOperationException("buffered message present: call reset() or use generateSignature()");
		}
		if (privKey == null) {
			throw new System.InvalidOperationException("HSSSigner not initialised for signature generation");
		}
		LmsContext context = privKey.GenerateLmsContext();
		context.BlockUpdate(message, 0, message.Length);
		return privKey.GenerateSignature(context);
	}

	/// <summary>
	/// Verify the passed in signature against the passed in message. This is the one-shot form; it
	/// must not be mixed with the buffered form, so a call made with data already absorbed through
	/// <see cref="HssSigner.Update"/> is refused rather than silently discarding it - call
	/// <see cref="HssSigner.Reset"/> first, or use <see cref="HssSigner.VerifySignature"/> to verify what was
	/// buffered.
	/// </summary>
	/// <param name="message">the message the signature is claimed to be over.</param>
	/// <param name="signature">the candidate signature.</param>
	/// <returns>true if the signature verifies, false otherwise.</returns>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if a buffered message is present, or the signer is not
	/// initialised for verification.
	/// </remarks>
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
			context = pubKey.GenerateLmsContext(signature);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			return false;
		}
		context.BlockUpdate(message, 0, message.Length);
		return pubKey.Verify(context);
	}

	/// <summary>
	/// Absorb a byte of the message to be signed or verified. The buffered message is consumed by
	/// <see cref="HssSigner.GenerateSignature"/> / <see cref="HssSigner.VerifySignature"/>, which reset the buffer.
	/// </summary>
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
