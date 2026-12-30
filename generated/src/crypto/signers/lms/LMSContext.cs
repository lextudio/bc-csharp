namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using LMOtsParameters = Org.BouncyCastle.Crypto.Parameters.LMOtsParameters;
using LMSigParameters = Org.BouncyCastle.Crypto.Parameters.LMSigParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/*
 * The digest an LMS or HSS message is absorbed into before it is signed or verified, carrying the
 * one-time key or signature the operation will use. Obtain one from
 * {@link org.bouncycastle.crypto.signers.LMSContextBasedSigner#generateLMSContext()} or
 * {@link org.bouncycastle.crypto.signers.LMSContextBasedVerifier#generateLMSContext(byte[])},
 * feed it the message through the {@link Digest} methods, then hand it back to the key. Its
 * contents are read by {@link LMSEngine} only.
 */
public partial class LmsContext : IDigest {
	private readonly byte[] C;

	private readonly LMOtsPrivateKey key;

	private readonly LMSigParameters sigParams;

	private readonly byte[][] path;

	private readonly LMOtsPublicKey publicKey;

	private readonly object signature;

	private LmsSignedPubKey[] signedPubKeys;

	private volatile IDigest digest;

	internal LmsContext(LMOtsPrivateKey key, LMSigParameters sigParams, IDigest digest, byte[] C, byte[][] path) {
		this.key = key;
		this.sigParams = sigParams;
		this.digest = digest;
		this.C = C;
		this.path = path;
		this.publicKey = null;
		this.signature = null;
	}

	internal LmsContext(LMOtsPublicKey publicKey, object signature, IDigest digest) {
		this.publicKey = publicKey;
		this.signature = signature;
		this.digest = digest;
		this.C = null;
		this.key = null;
		this.sigParams = null;
		this.path = null;
	}

	internal virtual byte[] GetC() {
		return C;
	}

	/*
	 * Write Q, the message hash, to the given buffer. The context cannot be used afterwards.
	 * <p>
	 * A caller that goes on to append the LM-OTS checksum needs two bytes beyond the value written here.
	 * </p>
	 *
	 * @param output the byte array Q is to be copied into.
	 * @param outOff the offset into the byte array Q is to start at.
	 * @return the number of bytes written.
	 */
	public virtual int OutputQ(byte[] output, int outOff) {
		IDigest digest = this.digest;
		int qLen = digest.GetDigestSize();
		if (outOff > output.Length - qLen) {
			throw new OutputLengthException("output buffer too short");
		}
		digest.DoFinal(output, outOff);
		this.digest = null;
		return qLen;
	}

	/*
	 * Take Q, the message hash, in the buffer shape the LM-OTS chaining expects: the N bytes of Q,
	 * followed by room for the two bytes of {@link LM_OTS#cksm(byte[], int, LMOtsParameters)} that the
	 * caller appends (RFC 8554 sec. 4.5). The context cannot be used afterwards.
	 */
	internal virtual byte[] CollectQ(LMOtsParameters otsParameters) {
		byte[] Q = new byte[otsParameters.GetN() + 2];
		OutputQ(Q, 0);
		return Q;
	}

	/*
	 * Kc, the LM-OTS public key the signature this context carries computes for itself over the
	 * message absorbed into it. The context cannot be used afterwards.
	 */
	internal virtual byte[] CalculateKc() {
		// Either an LMS signature, whose LM-OTS part this verifies, or a bare LM-OTS one
		LMOtsSignature otsSignature = (signature is LmsSignature) ? ((LmsSignature)signature).GetOtsSignature() : (LMOtsSignature)signature;
		return LM_Ots.CalculateKc(publicKey, otsSignature, CollectQ(publicKey.GetParameter()));
	}

	/*
	 * Complete the LMS signature of the one-time key this context was opened on, over the message
	 * absorbed into it (RFC 8554 sec. 5.4.1). The context cannot be used afterwards.
	 */
	internal virtual LmsSignature GenerateSignature() {
		byte[] Q = CollectQ(key.GetParameter());
		LMOtsSignature otsSignature = LM_Ots.Lm_ots_generate_signature(key, Q, C);
		return new LmsSignature(key.GetQ(), otsSignature, sigParams, path);
	}

	internal virtual byte[][] GetPath() {
		return path;
	}

	internal virtual LMOtsPrivateKey GetPrivateKey() {
		return key;
	}

	internal virtual LMOtsPublicKey GetPublicKey() {
		return publicKey;
	}

	internal virtual LMSigParameters GetSigParams() {
		return sigParams;
	}

	internal virtual object GetSignature() {
		return signature;
	}

	internal virtual LmsSignedPubKey[] GetSignedPubKeys() {
		return signedPubKeys;
	}

	internal virtual LmsContext WithSignedPublicKeys(LmsSignedPubKey[] signedPubKeys) {
		this.signedPubKeys = signedPubKeys;
		return this;
	}

	public virtual string AlgorithmName {
		get {
			return digest.AlgorithmName;
		}
	}

	public virtual int GetDigestSize() {
		return digest.GetDigestSize();
	}

	public virtual void Update(byte @in) {
		digest.Update(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		digest.BlockUpdate(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		return digest.DoFinal(@out, outOff);
	}

	public virtual void Reset() {
		digest.Reset();
	}
}
